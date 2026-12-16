package processor

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"regexp"

	"github.com/gin-gonic/gin"
	"github.com/mohae/deepcopy"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/internal/util"
	"github.com/free5gc/util/metrics/sbi"
)

// Phase 1/2a has one static UE policy section and does not track PTI across retransmissions
// (TS 24.501 clause D.2.1 abnormal cases are out of scope), so both are fixed constants. The
// slice/DNN steered to is configurable (pcfcfg.yaml's ntnSlice section) - see
// pcf_context.PCFContext.GetNtnSliceSNSSAI/GetNtnSliceDNN.
const (
	ntnPolicyUPSC = 1
	ntnPolicyPTI  = 1
)

func (p *Processor) HandleDeleteUEPoliciesPolAssoId(c *gin.Context, polAssoId string) {
	logger.UePolicyLog.Infof("Handle UE Policy Association Delete")

	ue := p.Context().PCFUeFindByPolicyId(polAssoId)
	if ue == nil || ue.GetUeUEPolicyData(polAssoId) == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found in PCF", util.CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}

	ue.DeleteUeUEPolicyData(polAssoId)
	c.Status(http.StatusNoContent)
}

func (p *Processor) HandleGetUEPoliciesPolAssoId(c *gin.Context, polAssoId string) {
	logger.UePolicyLog.Infof("Handle UE Policy Association Get")

	ue := p.Context().PCFUeFindByPolicyId(polAssoId)
	if ue == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found in PCF", util.CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}
	data := ue.GetUeUEPolicyData(polAssoId)
	if data == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found in PCF", util.CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}

	rsp := models.Pcf_UEPolCtrl_PolicyAssociation{
		UePolicy: base64.StdEncoding.EncodeToString(data.UePolicy),
	}
	c.JSON(http.StatusOK, rsp)
}

func (p *Processor) HandleUpdatePostUEPoliciesPolAssoId(
	c *gin.Context,
	polAssoId string,
	req models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest,
) {
	logger.UePolicyLog.Infof("Handle UE Policy Association Update")

	ue := p.Context().PCFUeFindByPolicyId(polAssoId)
	if ue == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found in PCF", util.CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}
	data := ue.GetUeUEPolicyData(polAssoId)
	if data == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found in PCF", util.CONTEXT_NOT_FOUND)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}

	if req.NotificationUri != "" {
		ue.UEPolicyMu.Lock()
		data.NotificationUri = req.NotificationUri
		ue.UEPolicyMu.Unlock()
	}

	// Phase 2b prototype: our URSP only varies by serving PLMN (see BuildStaticSliceSteeringURSPCommand),
	// so only PLMN_CH warrants rebuilding it. LOC_CH/PRA_CH are acknowledged with no rule change,
	// since the static slice-steering rule carries no location-based route selection descriptor.
	hasPlmnCh := false
	for _, trigger := range req.Triggers {
		if trigger == models.Pcf_UEPolCtrl_RequestTrigger_PLMN_CH {
			hasPlmnCh = true
			break
		}
	}
	if hasPlmnCh && req.PlmnId != nil &&
		mccPattern.MatchString(req.PlmnId.Mcc) && mncPattern.MatchString(req.PlmnId.Mnc) {
		p.reevaluateAndPushUEPolicy(ue, data, req.PlmnId.Mcc, req.PlmnId.Mnc)
	}

	c.JSON(http.StatusOK, models.Pcf_UEPolCtrl_PolicyUpdate{})
}

// reevaluateAndPushUEPolicy rebuilds the URSP for the new serving PLMN and, if the result
// differs from what was last delivered, pushes it to the UE asynchronously via AMF's
// Namf_Communication N1N2 Message Transfer service rather than returning it in the HTTP
// response - TS 24.501 Annex D models a triggered re-evaluation as an async push, not a
// synchronous reply to the trigger report. Logs and returns on failure; does not retry here
// (see the Phase 2b prototype note on retry/idempotency in the PR/issue discussion).
func (p *Processor) reevaluateAndPushUEPolicy(
	ue *pcf_context.UeContext, data *pcf_context.UeUEPolicyData, newMcc, newMnc string,
) {
	newUePolicy, err := pcf_context.BuildStaticSliceSteeringURSPCommand(
		ntnPolicyPTI, ntnPolicyUPSC, newMcc, newMnc, ntnSliceSNSSAI, ntnSliceDNN,
	)
	if err != nil {
		logger.UePolicyLog.Errorf("BuildStaticSliceSteeringURSP on PLMN_CH error[%+v]", err)
		return
	}

	ue.UEPolicyMu.Lock()
	unchanged := bytes.Equal(data.UePolicy, newUePolicy)
	if !unchanged {
		data.UePolicy = newUePolicy
	}
	guami := data.Guami
	ue.UEPolicyMu.Unlock()
	if unchanged || guami == nil {
		return
	}

	pcfSelf := p.Context()
	amfUri := p.Consumer().SendNFInstancesAMF(pcfSelf.NrfUri, *guami, models.Nrf_NFMgmt_ServiceName_NAMF_COMM)
	if amfUri == "" {
		logger.UePolicyLog.Warnf("PLMN_CH re-evaluation for supi[%s]: no AMF found for GUAMI[%+v]",
			ue.Supi, *guami)
		return
	}

	// Fire-and-forget: this HTTP handler has already committed to a 200 response to AMF's
	// trigger report (spec models the policy push as a separate, later N1N2 transfer, not
	// something the trigger-report response blocks on).
	//
	// failNotifUri is deliberately empty: PCF has no httpcallback route to receive an
	// N1N2TransferFailureNotification yet (see internal/sbi/api_httpcallback.go - only
	// /amfstatus exists today). Passing a URI here without a receiver would make AMF's
	// failure callback 404 silently; omitting it means a failed/timed-out push is only
	// visible via n1n2Err/rspData.Cause below, not reported back later. Adding that
	// callback route is real Phase 2 scope, not done in this prototype.
	go func() {
		rspData, n1n2Err := p.Consumer().N1N2MessageTransfer(
			amfUri, ue.Supi, models.Amf_Comm_N1MessageClass_UPDP, newUePolicy, "")
		if n1n2Err != nil {
			logger.UePolicyLog.Errorf("N1N2MessageTransfer for supi[%s] UE Policy push failed: %+v",
				ue.Supi, n1n2Err)
			return
		}
		if rspData != nil && rspData.Cause == models.Amf_Comm_N1N2MessageTransferCause_N1_MSG_NOT_TRANSFERRED {
			logger.UePolicyLog.Warnf("N1N2MessageTransfer for supi[%s] UE Policy push: %v",
				ue.Supi, rspData.Cause)
		}
	}()
}

func (p *Processor) HandlePostUEPolicies(
	c *gin.Context,
	polAssoId string,
	req models.Pcf_UEPolCtrl_PolicyAssociationRequest,
) {
	logger.UePolicyLog.Infof("Handle UE Policy Create Request")

	response, locationHeader, problemDetails := p.PostUEPoliciesProcedure(polAssoId, req)
	if response != nil {
		c.Header("Location", locationHeader)
		c.JSON(http.StatusCreated, response)
		return
	}
	c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
	c.JSON(int(problemDetails.Status), problemDetails)
}

// mccPattern/mncPattern match the TS 23.003 clause 12.1 digit-string format for MCC (3 digits)
// and MNC (2-3 digits), the same format ie.PlmnId.MarshalBinary requires.
var mccPattern = regexp.MustCompile(`^\d{3}$`)
var mncPattern = regexp.MustCompile(`^\d{2,3}$`)

func (p *Processor) PostUEPoliciesProcedure(polAssoId string,
	req models.Pcf_UEPolCtrl_PolicyAssociationRequest,
) (*models.Pcf_UEPolCtrl_PolicyAssociation, string, *models.ProblemDetails) {
	// Validate before creating any state, so a malformed request never leaves behind an
	// orphaned UeContext (or UEPolicyData entry) that nothing ever cleans up. This also makes
	// the encoder call below effectively infallible for real requests - ntnSliceSNSSAI/DNN are
	// fixed constants, so a validated ServingPlmn is the only variable encoder input.
	if req.ServingPlmn == nil ||
		!mccPattern.MatchString(req.ServingPlmn.Mcc) || !mncPattern.MatchString(req.ServingPlmn.Mnc) {
		problemDetail := util.GetProblemDetail("Missing Mandatory IE", util.ERROR_REQUEST_PARAMETERS)
		return nil, "", &problemDetail
	}

	pcfSelf := p.Context()

	// NewPCFUe is safe to call unconditionally: it returns the existing UeContext via
	// LoadOrStore if one is already in UePool for this Supi, atomically, so there is no
	// check-then-act window between a Load and a would-be Store here.
	ue, err := pcfSelf.NewPCFUe(req.Supi)
	if err != nil {
		problemDetail := util.GetProblemDetail("Supi Format Error", util.ERROR_REQUEST_PARAMETERS)
		return nil, "", &problemDetail
	}

	uePolicy, assolId := ue.NewUeUEPolicyData(req)

	rsds := []pcf_context.RouteSelectionDescriptor{
		{SNSSAI: pcfSelf.GetNtnSliceSNSSAI(), DNN: pcfSelf.GetNtnSliceDNN()},
	}
	uePolicyBytes, err := pcf_context.BuildStaticSliceSteeringURSPCommand(
		ntnPolicyPTI, ntnPolicyUPSC, req.ServingPlmn.Mcc, req.ServingPlmn.Mnc, rsds,
	)
	if err != nil {
		ue.DeleteUeUEPolicyData(assolId)
		// CompareAndDelete only removes the pool entry if it is still exactly this ue pointer,
		// so a concurrent request that is legitimately using the same UeContext for other data
		// (e.g. AM Policy) is never torn down here.
		pcfSelf.UePool.CompareAndDelete(ue.Supi, ue)
		problemDetail := util.GetProblemDetail("Failed to build UE Policy", util.USER_UNKNOWN)
		logger.UePolicyLog.Errorf("BuildStaticSliceSteeringURSP error[%+v]", err)
		return nil, "", &problemDetail
	}
	uePolicy.UePolicy = uePolicyBytes

	response := &models.Pcf_UEPolCtrl_PolicyAssociation{
		Request:  deepcopy.Copy(&req).(*models.Pcf_UEPolCtrl_PolicyAssociationRequest),
		UePolicy: base64.StdEncoding.EncodeToString(uePolicyBytes),
	}
	locationHeader := util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL, assolId)
	logger.UePolicyLog.Tracef("UEPolicy association Id[%s] Create", assolId)
	return response, locationHeader, nil
}
