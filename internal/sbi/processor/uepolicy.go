package processor

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mohae/deepcopy"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/internal/util"
	"github.com/free5gc/pcf/pkg/factory"
	"github.com/free5gc/util/metrics/sbi"
)

// n1n2PushMaxAttempts/n1n2PushRetryBackoff bound the immediate retry on a failed push: three
// total attempts, 2s apart, is enough to ride out a transient HTTP/NRF-discovery hiccup without
// looping indefinitely against an AMF or UE that is genuinely unreachable - TS 29.518 gives no
// retry count of its own here, this is a deliberately conservative local choice.
const (
	n1n2PushMaxAttempts  = 3
	n1n2PushRetryBackoff = 2 * time.Second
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
	hasPlmnCh, hasSatCategoryChg := false, false
	for _, trigger := range req.Triggers {
		switch trigger {
		case models.Pcf_UEPolCtrl_RequestTrigger_PLMN_CH:
			hasPlmnCh = true
		case models.Pcf_UEPolCtrl_RequestTrigger_SAT_CATEGORY_CHG:
			hasSatCategoryChg = true
		}
	}
	// Security review finding: polAssoId is derived from Supi plus a counter (see
	// NewUeUEPolicyData), guessable/enumerable, not a secret, so this requires the caller to
	// also assert the Guami recorded at creation (mirroring AM Policy's reflect.DeepEqual
	// check) before acting on a PLMN_CH report. This is a body-field match, not an identity
	// check against NRF/the access token subject - it stops a caller that doesn't know the
	// Guami, not one that has also guessed or copied it; a request that doesn't match is
	// silently ignored rather than acted on.
	if hasPlmnCh && req.PlmnId != nil &&
		mccPattern.MatchString(req.PlmnId.Mcc) && mncPattern.MatchString(req.PlmnId.Mnc) {
		ue.UEPolicyMu.Lock()
		storedGuami := data.Guami
		ue.UEPolicyMu.Unlock()

		if req.Guami != nil && storedGuami != nil && reflect.DeepEqual(*req.Guami, *storedGuami) {
			if hasSatCategoryChg {
				ue.UEPolicyMu.Lock()
				data.SatBackhaulCategory = req.SatBackhaulCategory
				ue.UEPolicyMu.Unlock()
				hasSatCategoryChg = false
			}
			p.reevaluateAndPushUEPolicy(ue, data, req.PlmnId.Mcc, req.PlmnId.Mnc)
		} else {
			logger.UePolicyLog.Warnf(
				"PLMN_CH trigger for polAssoId[%s] rejected: caller's Guami[%+v] does not match the "+
					"association's recorded Guami[%+v]", polAssoId, req.Guami, storedGuami)
		}
	}
	if hasSatCategoryChg {
		p.handleSatCategoryChg(ue, data, req)
	}

	c.JSON(http.StatusOK, models.Pcf_UEPolCtrl_PolicyUpdate{})
}

// handleSatCategoryChg re-evaluates the URSP for a changed satellite backhaul category, under the same Guami
// check as a PLMN change, for the serving PLMN the AMF reports or else the one recorded at creation.
func (p *Processor) handleSatCategoryChg(
	ue *pcf_context.UeContext, data *pcf_context.UeUEPolicyData,
	req models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest,
) {
	ue.UEPolicyMu.Lock()
	storedGuami, plmn := data.Guami, data.ServingPlmn
	ue.UEPolicyMu.Unlock()
	if req.PlmnId != nil {
		plmn = &models.PlmnIdNid{Mcc: req.PlmnId.Mcc, Mnc: req.PlmnId.Mnc}
	}

	if req.Guami == nil || storedGuami == nil || !reflect.DeepEqual(*req.Guami, *storedGuami) {
		logger.UePolicyLog.Warnf(
			"SAT_CATEGORY_CHG trigger for polAssoId[%s] rejected: caller's Guami[%+v] does not match the "+
				"association's recorded Guami[%+v]", data.PolAssoId, req.Guami, storedGuami)
		return
	}
	if plmn == nil || !mccPattern.MatchString(plmn.Mcc) || !mncPattern.MatchString(plmn.Mnc) {
		logger.UePolicyLog.Warnf("SAT_CATEGORY_CHG trigger for polAssoId[%s] ignored: no valid serving PLMN",
			data.PolAssoId)
		return
	}
	ue.UEPolicyMu.Lock()
	data.SatBackhaulCategory = req.SatBackhaulCategory
	ue.UEPolicyMu.Unlock()
	p.reevaluateAndPushUEPolicy(ue, data, plmn.Mcc, plmn.Mnc)
}

// reevaluateAndPushUEPolicy rebuilds the URSP for the new serving PLMN and, if the result
// differs from what was last delivered, pushes it to the UE asynchronously via AMF's
// Namf_Communication N1N2 Message Transfer service rather than returning it in the HTTP
// response - TS 24.501 Annex D models a triggered re-evaluation as an async push, not a
// synchronous reply to the trigger report.
func (p *Processor) reevaluateAndPushUEPolicy(
	ue *pcf_context.UeContext, data *pcf_context.UeUEPolicyData, newMcc, newMnc string,
) {
	pcfSelf := p.Context()
	ue.UEPolicyMu.Lock()
	category := data.SatBackhaulCategory
	ue.UEPolicyMu.Unlock()
	newUePolicy, err := p.buildUePolicy(newMcc, newMnc, category)
	if err != nil {
		logger.UePolicyLog.Errorf("build URSP on re-evaluation error[%+v]", err)
		return
	}

	ue.UEPolicyMu.Lock()
	unchanged := bytes.Equal(data.UePolicy, newUePolicy)
	if !unchanged {
		data.UePolicy = newUePolicy
		data.Generation++
	}
	generation := data.Generation
	guami := data.Guami
	ue.UEPolicyMu.Unlock()
	if unchanged || guami == nil {
		return
	}

	amfUri := p.Consumer().SendNFInstancesAMF(pcfSelf.NrfUri, *guami, models.Nrf_NFMgmt_ServiceName_NAMF_COMM)
	if amfUri == "" {
		logger.UePolicyLog.Warnf("PLMN_CH re-evaluation for supi[%s]: no AMF found for GUAMI[%+v]",
			ue.Supi, *guami)
		ue.UeUEPolicyRevert(data.PolAssoId, generation)
		return
	}

	// failNotifUri points AMF at our own /n1n2failure callback (see api_httpcallback.go), so a
	// later async failure (e.g. UE never responds to paging) is reported back and logged
	// instead of silently vanishing. This is still a one-way notification, not a retry trigger:
	// automatically re-pushing every time that callback fires would loop forever against a UE
	// that is genuinely, persistently unreachable, so it only logs - see
	// HandleN1N2TransferFailureNotify.
	failNotifUri := fmt.Sprintf("%s"+factory.PcfCallbackResUriPrefix+"/n1n2failure", pcfSelf.GetIPv4Uri())

	// Fire-and-forget: this HTTP handler has already committed to a 200 response to AMF's
	// trigger report (spec models the policy push as a separate, later N1N2 transfer, not
	// something the trigger-report response blocks on). Retries a bounded number of times on a
	// synchronous failure (the immediate HTTP call to AMF failing, or AMF synchronously
	// reporting it couldn't accept the transfer) - this is distinct from the async failure
	// notification above, which covers failures AMF can only discover after accepting the
	// request (e.g. paging timeout).
	go func() {
		delivered := pushN1N2WithRetry(ue, data.PolAssoId, generation, n1n2PushMaxAttempts, n1n2PushRetryBackoff,
			func() (*models.Amf_Comm_N1N2MessageTransferRspData, error) {
				return p.Consumer().N1N2MessageTransfer(
					amfUri, ue.Supi, models.Amf_Comm_N1MessageClass_UPDP, newUePolicy, failNotifUri)
			})
		if delivered {
			ue.UeUEPolicyDelivered(data.PolAssoId, newUePolicy)
		} else {
			ue.UeUEPolicyRevert(data.PolAssoId, generation)
		}
	}()
}

// pushN1N2WithRetry calls transfer up to maxAttempts times, waiting backoff between attempts,
// stopping as soon as a call neither errors nor reports N1_MSG_NOT_TRANSFERRED. Factored out of
// reevaluateAndPushUEPolicy's goroutine so the retry/backoff/give-up behavior is unit-testable
// without a live Consumer/AMF. Before each attempt it checks that polAssoId is still at
// generation, abandoning a delayed retry that a deletion or newer re-evaluation has superseded.
// It reports whether the transfer was accepted.
func pushN1N2WithRetry(
	ue *pcf_context.UeContext, polAssoId string, generation uint64,
	maxAttempts int, backoff time.Duration,
	transfer func() (*models.Amf_Comm_N1N2MessageTransferRspData, error),
) bool {
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if !ue.UeUEPolicyCurrent(polAssoId, generation) {
			logger.UePolicyLog.Infof(
				"N1N2MessageTransfer for polAssoId[%s] abandoned before attempt %d/%d: "+
					"association deleted or superseded by a newer re-evaluation",
				polAssoId, attempt, maxAttempts)
			return false
		}
		rspData, n1n2Err := transfer()
		if n1n2Err == nil &&
			(rspData == nil || rspData.Cause != models.Amf_Comm_N1N2MessageTransferCause_N1_MSG_NOT_TRANSFERRED) {
			return true
		}
		logger.UePolicyLog.Warnf(
			"N1N2MessageTransfer for supi[%s] UE Policy push attempt %d/%d failed: err[%+v] cause[%v]",
			ue.Supi, attempt, maxAttempts, n1n2Err, rspData)
		if attempt < maxAttempts {
			time.Sleep(backoff)
		}
	}
	logger.UePolicyLog.Errorf(
		"N1N2MessageTransfer for supi[%s] UE Policy push failed after %d attempts, giving up",
		ue.Supi, maxAttempts)
	return false
}

// buildUePolicy builds the UE policy container: the rule steering all traffic to the NTN slice, preceded by the
// rule for services deployed on a GEO satellite when the AMF reports a GEO satellite backhaul and the PCF is
// configured with one (TS 23.501 clause 5.43.2).
func (p *Processor) buildUePolicy(mcc, mnc string, category models.SatelliteBackhaulCategory) ([]byte, error) {
	pcfSelf := p.Context()
	rsds := []pcf_context.RouteSelectionDescriptor{
		{SNSSAI: pcfSelf.GetNtnSliceSNSSAI(), DNN: pcfSelf.GetNtnSliceDNN()},
	}
	if geo := pcfSelf.GeoSatelliteRule; geo != nil && category == models.SatelliteBackhaulCategory_GEO {
		return pcf_context.BuildGeoSatelliteURSPCommand(ntnPolicyPTI, ntnPolicyUPSC, mcc, mnc, *geo, rsds)
	}
	return pcf_context.BuildStaticSliceSteeringURSPCommand(ntnPolicyPTI, ntnPolicyUPSC, mcc, mnc, rsds)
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

// supiPattern restricts the SUPI to an IMSI because it is used as a path segment in the N1N2
// transfer URL sent to AMF, where the OpenAPI client does not escape it.
var supiPattern = regexp.MustCompile(`^imsi-\d{5,15}$`)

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
	if !supiPattern.MatchString(req.Supi) {
		problemDetail := util.GetProblemDetail("Supi Format Error", util.ERROR_REQUEST_PARAMETERS)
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

	uePolicyBytes, err := p.buildUePolicy(req.ServingPlmn.Mcc, req.ServingPlmn.Mnc, req.SatBackhaulCategory)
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
	uePolicy.DeliveredUePolicy = uePolicyBytes

	response := &models.Pcf_UEPolCtrl_PolicyAssociation{
		Request:  deepcopy.Copy(&req).(*models.Pcf_UEPolCtrl_PolicyAssociationRequest),
		UePolicy: base64.StdEncoding.EncodeToString(uePolicyBytes),
	}
	locationHeader := util.GetResourceUri(models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL, assolId)
	logger.UePolicyLog.Tracef("UEPolicy association Id[%s] Create", assolId)
	return response, locationHeader, nil
}
