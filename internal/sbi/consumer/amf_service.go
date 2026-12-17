package consumer

import (
	"fmt"
	"strings"
	"sync"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/amf/Comm"
	"github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/pkg/factory"
	sbi_metrics "github.com/free5gc/util/metrics/sbi"
)

type namfService struct {
	consumer *Consumer

	nfComMu sync.RWMutex

	nfComClients map[string]*Comm.APIClient
}

func (s *namfService) getNFCommunicationClient(uri string) *Comm.APIClient {
	if uri == "" {
		return nil
	}
	s.nfComMu.RLock()
	client, ok := s.nfComClients[uri]
	if ok {
		defer s.nfComMu.RUnlock()
		return client
	}

	configuration := Comm.NewConfiguration()
	configuration.SetBasePath(uri)
	configuration.SetMetrics(sbi_metrics.SbiMetricHook)
	client = Comm.NewAPIClient(configuration)

	s.nfComMu.RUnlock()
	s.nfComMu.Lock()
	defer s.nfComMu.Unlock()
	s.nfComClients[uri] = client
	return client
}

func (s *namfService) AmfStatusChangeSubscribe(amfUri string, guamiList []models.Guami) (
	problemDetails *models.ProblemDetails, err error,
) {
	logger.ConsumerLog.Debugf("PCF Subscribe to AMF status[%+v]", amfUri)
	pcfContext := s.consumer.pcf.Context()

	// Set client and set url
	client := s.getNFCommunicationClient(amfUri)

	subscriptionData := models.Amf_Comm_SubscriptionData{
		AmfStatusUri: fmt.Sprintf("%s"+factory.PcfCallbackResUriPrefix+"/amfstatus", pcfContext.GetIPv4Uri()),
		GuamiList:    guamiList,
	}
	amfStausChangeRequest := &Comm.AMFStatusChangeSubscribeRequest{
		RequestBody: &subscriptionData,
	}
	ctx, pd, err := pcfContext.GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NAMF_COMM, models.Nrf_NFMgmt_NFType_AMF)
	if err != nil {
		return pd, err
	}
	res, localErr := client.SubscriptionsCollectionCollectionApi.AMFStatusChangeSubscribe(
		ctx, amfStausChangeRequest)

	if localErr == nil {
		locationHeader := res.Location
		logger.ConsumerLog.Debugf("location header: %+v", locationHeader)

		subscriptionID := locationHeader[strings.LastIndex(locationHeader, "/")+1:]
		amfStatusSubsData := pcf_context.AMFStatusSubscriptionData{
			AmfUri:       amfUri,
			AmfStatusUri: res.Amf_Comm_SubscriptionData.AmfStatusUri,
			GuamiList:    res.Amf_Comm_SubscriptionData.GuamiList,
		}
		pcfContext.NewAmfStatusSubscription(subscriptionID, amfStatusSubsData)
	}

	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return nil, localErr
	}
	return nil, localErr
}

// N1N2MessageTransfer pushes n1Payload to supi via AMF's Namf_Communication N1N2 Message
// Transfer service (TS 29.518 clause 5.2.2.3), using amfUri resolved by the caller (e.g. via
// SendNFInstancesAMF keyed on the UE's GUAMI). n1MessageClass selects the N1 container type
// (e.g. UPDP for a UE Policy container); failNotifUri, if non-empty, is where AMF reports back
// an asynchronous N1N2 transfer failure (TS 29.518 clause 5.2.2.5.3) instead of this call
// blocking for delivery confirmation - delivery to the UE itself is never synchronous.
func (s *namfService) N1N2MessageTransfer(
	amfUri, supi string, n1MessageClass models.Amf_Comm_N1MessageClass, n1Payload []byte, failNotifUri string,
) (*models.Amf_Comm_N1N2MessageTransferRspData, error) {
	client := s.getNFCommunicationClient(amfUri)
	if client == nil {
		return nil, fmt.Errorf("N1N2MessageTransfer client is nil: (%v)", amfUri)
	}

	pcfContext := s.consumer.pcf.Context()
	ctx, _, err := pcfContext.GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NAMF_COMM, models.Nrf_NFMgmt_NFType_AMF)
	if err != nil {
		return nil, err
	}

	n1n2Request := models.N1N2MessageTransferRequestBody{
		JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{
			N1MessageContainer: &models.Amf_Comm_N1MessageContainer{
				N1MessageClass:   n1MessageClass,
				N1MessageContent: &models.RefToBinaryData{ContentId: "N1_MSG"},
			},
			N1n2FailureTxfNotifURI: failNotifUri,
		},
		BinaryDataN1Message: &multipart.RelatedContent{ContentID: "N1_MSG", Content: n1Payload},
	}

	n1n2MessageTransferRequest := &Comm.N1N2MessageTransferRequest{
		UeContextId: &supi,
		RequestBody: &n1n2Request,
	}

	rsp, localErr := client.N1N2MessageCollectionCollectionApi.N1N2MessageTransfer(ctx, n1n2MessageTransferRequest)
	if localErr != nil || rsp == nil {
		return nil, localErr
	}
	return rsp.Amf_Comm_N1N2MessageTransferRspData, nil
}
