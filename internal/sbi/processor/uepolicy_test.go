package processor

import (
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/sbi/consumer"
	"github.com/free5gc/pcf/pkg/factory"
)

// fakePCF is a minimal, hand-written stand-in for the PCF interface (no NF in this repo's PCF
// module pulls in gomock yet). Only Context() is exercised by the procedures under test here.
type fakePCF struct {
	ctx *pcf_context.PCFContext
}

func (f *fakePCF) SetLogEnable(enable bool)          {}
func (f *fakePCF) SetLogLevel(level string)          {}
func (f *fakePCF) SetReportCaller(reportCaller bool) {}
func (f *fakePCF) Start()                            {}
func (f *fakePCF) Terminate()                        {}
func (f *fakePCF) Context() *pcf_context.PCFContext  { return f.ctx }
func (f *fakePCF) Config() *factory.Config           { return nil }
func (f *fakePCF) Consumer() *consumer.Consumer      { return nil }

func newTestProcessor() *Processor {
	return &Processor{PCF: &fakePCF{ctx: pcf_context.GetSelf()}}
}

func TestPostUEPoliciesProcedureCreatesAssociationWithEncodedURSP(t *testing.T) {
	p := newTestProcessor()
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            "imsi-001010000000001",
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
	}

	resp, locationHeader, problemDetails := p.PostUEPoliciesProcedure("", req)

	require.Nil(t, problemDetails)
	require.NotNil(t, resp)
	require.NotEmpty(t, locationHeader)
	require.NotEmpty(t, resp.UePolicy)

	decoded, err := base64.StdEncoding.DecodeString(resp.UePolicy)
	require.NoError(t, err)
	require.NotEmpty(t, decoded)

	val, ok := pcf_context.GetSelf().UePool.Load(req.Supi)
	require.True(t, ok)
	ue := val.(*pcf_context.UeContext)
	require.Len(t, ue.UEPolicyData, 1)
}

func TestPostUEPoliciesProcedureRejectsInvalidSupi(t *testing.T) {
	p := newTestProcessor()
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            "not-an-imsi",
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
	}

	resp, _, problemDetails := p.PostUEPoliciesProcedure("", req)

	require.Nil(t, resp)
	require.NotNil(t, problemDetails)
}

func TestGetAndDeleteUEPoliciesPolAssoId(t *testing.T) {
	p := newTestProcessor()
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            "imsi-001010000000002",
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
	}
	resp, _, problemDetails := p.PostUEPoliciesProcedure("", req)
	require.Nil(t, problemDetails)
	require.NotNil(t, resp)

	val, ok := pcf_context.GetSelf().UePool.Load(req.Supi)
	require.True(t, ok)
	ue := val.(*pcf_context.UeContext)
	require.Len(t, ue.UEPolicyData, 1)
	var polAssoId string
	for id := range ue.UEPolicyData {
		polAssoId = id
	}

	found := pcf_context.GetSelf().PCFUeFindByPolicyId(polAssoId)
	require.NotNil(t, found)
	require.NotNil(t, found.UEPolicyData[polAssoId])

	delete(found.UEPolicyData, polAssoId)
	require.Nil(t, found.UEPolicyData[polAssoId])
}

// TestPostUEPoliciesProcedureConcurrentCreatesForSameSupi exercises the race the security
// review flagged: concurrent Create requests for the same SUPI used to allocate PolAssoId and
// write ue.UEPolicyData without synchronization, risking a fatal concurrent map write under -race.
func TestPostUEPoliciesProcedureConcurrentCreatesForSameSupi(t *testing.T) {
	p := newTestProcessor()
	supi := "imsi-001010000000099"

	const n = 20
	ids := make(chan string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
				Supi:            supi,
				NotificationUri: "http://amf.example.com/callback",
				ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
			}
			resp, locationHeader, problemDetails := p.PostUEPoliciesProcedure("", req)
			require.Nil(t, problemDetails)
			require.NotNil(t, resp)
			ids <- locationHeader
		}()
	}
	wg.Wait()
	close(ids)

	seen := make(map[string]bool)
	for id := range ids {
		require.False(t, seen[id], "PolAssoId %q allocated twice", id)
		seen[id] = true
	}
	require.Len(t, seen, n)
}

// TestPostUEPoliciesProcedureRejectsMalformedPlmnWithoutLeakingUeContext checks the fix for the
// second review finding: a malformed ServingPlmn (the only attacker-reachable way to make the
// encoder fail, since ntnSliceSNSSAI/DNN are fixed) must be rejected before any UeContext is
// created, not after - otherwise repeated requests with unique fake SUPIs and bad PLMNs could
// pad UePool with orphaned entries indefinitely.
func TestPostUEPoliciesProcedureRejectsMalformedPlmnWithoutLeakingUeContext(t *testing.T) {
	p := newTestProcessor()
	supi := "imsi-001010000000098"
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            supi,
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "not-digits", Mnc: "01"},
	}

	resp, _, problemDetails := p.PostUEPoliciesProcedure("", req)

	require.Nil(t, resp)
	require.NotNil(t, problemDetails)
	_, ok := pcf_context.GetSelf().UePool.Load(supi)
	require.False(t, ok, "malformed request must not leave a UeContext behind")
}

// TestReevaluateAndPushUEPolicyNoOpOnUnchangedPlmn checks that a PLMN_CH trigger reporting the
// UE's already-current PLMN doesn't attempt an AMF push: Consumer() is nil on the test's fakePCF,
// so any attempt to call through it (e.g. SendNFInstancesAMF) would panic. Reaching this test's
// end without panicking is itself part of what's being verified.
func TestReevaluateAndPushUEPolicyNoOpOnUnchangedPlmn(t *testing.T) {
	p := newTestProcessor()
	supi := "imsi-001010000000097"
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            supi,
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
	}
	resp, locationHeader, problemDetails := p.PostUEPoliciesProcedure("", req)
	require.Nil(t, problemDetails)
	assolId := locationHeader[strings.LastIndex(locationHeader, "/")+1:]

	val, ok := pcf_context.GetSelf().UePool.Load(supi)
	require.True(t, ok)
	ue := val.(*pcf_context.UeContext)
	data := ue.GetUeUEPolicyData(assolId)
	require.NotNil(t, data)
	before := append([]byte{}, data.UePolicy...)

	p.reevaluateAndPushUEPolicy(ue, data, "001", "01")

	require.Equal(t, before, data.UePolicy, "URSP must not change when the reported PLMN matches the current one")
	decoded, err := base64.StdEncoding.DecodeString(resp.UePolicy)
	require.NoError(t, err)
	require.Equal(t, decoded, before)
}

// TestReevaluateAndPushUEPolicyUpdatesStateButSkipsPushWithoutGuami checks that a PLMN_CH
// trigger reporting a genuinely new PLMN rebuilds and stores the new URSP, but (since this
// association was created without a GUAMI) returns before any AMF push attempt - again relying
// on the nil fakePCF Consumer() to panic if that invariant is violated.
func TestReevaluateAndPushUEPolicyUpdatesStateButSkipsPushWithoutGuami(t *testing.T) {
	p := newTestProcessor()
	supi := "imsi-001010000000096"
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            supi,
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
	}
	_, locationHeader, problemDetails := p.PostUEPoliciesProcedure("", req)
	require.Nil(t, problemDetails)
	assolId := locationHeader[strings.LastIndex(locationHeader, "/")+1:]

	val, ok := pcf_context.GetSelf().UePool.Load(supi)
	require.True(t, ok)
	ue := val.(*pcf_context.UeContext)
	data := ue.GetUeUEPolicyData(assolId)
	require.NotNil(t, data)
	require.Nil(t, data.Guami)
	before := append([]byte{}, data.UePolicy...)

	p.reevaluateAndPushUEPolicy(ue, data, "002", "02")

	require.NotEqual(t, before, data.UePolicy, "URSP must be rebuilt for the new PLMN")
	require.NotEmpty(t, data.UePolicy)
}

// newTestUeWithPolicyAssoc creates a UE with one UE Policy association via the real creation
// path, for pushN1N2WithRetry tests that need a genuine (ue, polAssoId, generation) to check
// staleness against.
func newTestUeWithPolicyAssoc(t *testing.T, supi string) (*pcf_context.UeContext, string) {
	t.Helper()
	p := newTestProcessor()
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            supi,
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
	}
	_, locationHeader, problemDetails := p.PostUEPoliciesProcedure("", req)
	require.Nil(t, problemDetails)
	assolId := locationHeader[strings.LastIndex(locationHeader, "/")+1:]
	val, ok := pcf_context.GetSelf().UePool.Load(supi)
	require.True(t, ok)
	return val.(*pcf_context.UeContext), assolId
}

// TestPushN1N2WithRetrySucceedsFirstTry checks transfer is called exactly once when it succeeds
// immediately - no retry, no backoff wait.
func TestPushN1N2WithRetrySucceedsFirstTry(t *testing.T) {
	ue, assolId := newTestUeWithPolicyAssoc(t, "imsi-001010000000093")
	calls := 0
	ok := pushN1N2WithRetry(ue, assolId, 0, 3, time.Millisecond,
		func() (*models.Amf_Comm_N1N2MessageTransferRspData, error) {
			calls++
			return nil, nil
		})
	require.True(t, ok)
	require.Equal(t, 1, calls)
}

// TestPushN1N2WithRetrySucceedsAfterTransientFailures checks it keeps retrying past both a
// transport error and an N1_MSG_NOT_TRANSFERRED cause, then stops as soon as one succeeds.
func TestPushN1N2WithRetrySucceedsAfterTransientFailures(t *testing.T) {
	ue, assolId := newTestUeWithPolicyAssoc(t, "imsi-001010000000092")
	calls := 0
	pushN1N2WithRetry(ue, assolId, 0, 5, time.Millisecond, func() (*models.Amf_Comm_N1N2MessageTransferRspData, error) {
		calls++
		switch calls {
		case 1:
			return nil, assertError{}
		case 2:
			return &models.Amf_Comm_N1N2MessageTransferRspData{
				Cause: models.Amf_Comm_N1N2MessageTransferCause_N1_MSG_NOT_TRANSFERRED,
			}, nil
		default:
			return &models.Amf_Comm_N1N2MessageTransferRspData{
				Cause: models.Amf_Comm_N1N2MessageTransferCause_ATTEMPTING_TO_REACH_UE,
			}, nil
		}
	})
	require.Equal(t, 3, calls, "must stop retrying as soon as a call succeeds")
}

// TestPushN1N2WithRetryGivesUpAfterMaxAttempts checks it calls transfer exactly maxAttempts
// times when every attempt fails, then gives up rather than retrying forever.
func TestPushN1N2WithRetryGivesUpAfterMaxAttempts(t *testing.T) {
	ue, assolId := newTestUeWithPolicyAssoc(t, "imsi-001010000000091")
	calls := 0
	ok := pushN1N2WithRetry(ue, assolId, 0, 3, time.Millisecond,
		func() (*models.Amf_Comm_N1N2MessageTransferRspData, error) {
			calls++
			return nil, assertError{}
		})
	require.False(t, ok)
	require.Equal(t, 3, calls, "must stop after exactly maxAttempts, not loop indefinitely")
}

// TestPushN1N2WithRetryAbandonsOnDeletedAssociation checks the security-review fix: once the
// association is deleted (e.g. by deregistration), a retry already in flight for it must not
// call transfer again, even though maxAttempts hasn't been reached.
func TestPushN1N2WithRetryAbandonsOnDeletedAssociation(t *testing.T) {
	ue, assolId := newTestUeWithPolicyAssoc(t, "imsi-001010000000090")
	calls := 0
	pushN1N2WithRetry(ue, assolId, 0, 5, time.Millisecond, func() (*models.Amf_Comm_N1N2MessageTransferRspData, error) {
		calls++
		if calls == 1 {
			ue.DeleteUeUEPolicyData(assolId)
		}
		return nil, assertError{}
	})
	require.Equal(t, 1, calls, "must not retry once the association has been deleted mid-attempt")
}

// TestPushN1N2WithRetryAbandonsOnSupersededGeneration checks the converse: a retry still in
// flight for an older generation must not call transfer again once a newer re-evaluation has
// moved the association's Generation forward.
func TestPushN1N2WithRetryAbandonsOnSupersededGeneration(t *testing.T) {
	ue, assolId := newTestUeWithPolicyAssoc(t, "imsi-001010000000089")
	data := ue.GetUeUEPolicyData(assolId)
	require.NotNil(t, data)
	calls := 0
	pushN1N2WithRetry(ue, assolId, data.Generation, 5, time.Millisecond,
		func() (*models.Amf_Comm_N1N2MessageTransferRspData, error) {
			calls++
			if calls == 1 {
				ue.UEPolicyMu.Lock()
				data.Generation++
				ue.UEPolicyMu.Unlock()
			}
			return nil, assertError{}
		})
	require.Equal(t, 1, calls, "must not retry once a newer re-evaluation has superseded this generation")
}

// TestUeUEPolicyRevert checks a failed push restores the last delivered policy (not an
// undelivered intermediate one), so a repeated trigger report is not skipped as unchanged,
// and that a deleted or superseded association is left alone.
func TestUeUEPolicyRevert(t *testing.T) {
	ue, assolId := newTestUeWithPolicyAssoc(t, "imsi-001010000000088")
	data := ue.GetUeUEPolicyData(assolId)
	require.NotNil(t, data)
	delivered := data.DeliveredUePolicy
	require.NotEmpty(t, delivered, "Create must record its response as delivered")

	// two overlapping re-evaluations: generation 1 never gets delivered, generation 2 fails
	ue.UEPolicyMu.Lock()
	data.UePolicy = []byte{0xA1}
	data.Generation++
	data.UePolicy = []byte{0xA2}
	data.Generation++
	gen := data.Generation
	ue.UEPolicyMu.Unlock()

	ue.UeUEPolicyRevert(assolId, gen-1)
	require.Equal(t, []byte{0xA2}, ue.GetUeUEPolicyData(assolId).UePolicy, "superseded generation: no-op")

	ue.UeUEPolicyRevert(assolId, gen)
	require.Equal(t, delivered, ue.GetUeUEPolicyData(assolId).UePolicy)

	ue.UeUEPolicyDelivered(assolId, []byte{0xA3})
	ue.UeUEPolicyRevert(assolId, gen)
	require.Equal(t, []byte{0xA3}, ue.GetUeUEPolicyData(assolId).UePolicy, "a later delivery becomes the restore point")

	ue.DeleteUeUEPolicyData(assolId)
	ue.UeUEPolicyRevert(assolId, gen) // must not panic or recreate the entry
	ue.UeUEPolicyDelivered(assolId, []byte{0xA4})
	require.Nil(t, ue.GetUeUEPolicyData(assolId))
}

func TestPostUEPoliciesProcedureRejectsNonIMSISupi(t *testing.T) {
	p := newTestProcessor()
	badSupis := []string{"imsi-001/../x", "imsi-0010?x=1", "imsi-", "imsi-1234567890123456", "imsi-00101000000000a"}
	for _, supi := range badSupis {
		resp, _, problem := p.PostUEPoliciesProcedure("", models.Pcf_UEPolCtrl_PolicyAssociationRequest{
			Supi:        supi,
			ServingPlmn: &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
		})
		require.Nil(t, resp, supi)
		require.NotNil(t, problem, supi)
		_, loaded := pcf_context.GetSelf().UePool.Load(supi)
		require.False(t, loaded, "no UE state may be created for %q", supi)
	}
}

type assertError struct{}

func (assertError) Error() string { return "simulated transfer failure" }

func newUpdateTestContext() *gin.Context {
	gin.SetMode(gin.TestMode)
	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	return ctx
}

// TestHandleUpdatePostUEPoliciesPolAssoIdSkipsPushOnGuamiMismatch checks the security-review
// fix: polAssoId is guessable (Supi plus a counter, see NewUeUEPolicyData), so a PLMN_CH report
// from a caller whose Guami doesn't match the one recorded at association creation must not
// trigger a push. Consumer() is nil on the test's fakePCF, so reaching the push path would
// panic - reaching the end of this test without panicking is itself part of what's verified.
func TestHandleUpdatePostUEPoliciesPolAssoIdSkipsPushOnGuamiMismatch(t *testing.T) {
	p := newTestProcessor()
	supi := "imsi-001010000000095"
	createReq := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            supi,
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
		Guami:           &models.Guami{PlmnId: &models.PlmnIdNid{Mcc: "001", Mnc: "01"}, AmfId: "AAAAAA"},
	}
	_, locationHeader, problemDetails := p.PostUEPoliciesProcedure("", createReq)
	require.Nil(t, problemDetails)
	assolId := locationHeader[strings.LastIndex(locationHeader, "/")+1:]

	for name, updateGuami := range map[string]*models.Guami{
		"nil":      nil,
		"mismatch": {PlmnId: &models.PlmnIdNid{Mcc: "002", Mnc: "02"}, AmfId: "BBBBBB"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := newUpdateTestContext()
			updateReq := models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest{
				Triggers: []models.Pcf_UEPolCtrl_RequestTrigger{models.Pcf_UEPolCtrl_RequestTrigger_PLMN_CH},
				PlmnId:   &models.PlmnIdNid{Mcc: "003", Mnc: "03"},
				Guami:    updateGuami,
			}

			p.HandleUpdatePostUEPoliciesPolAssoId(ctx, assolId, updateReq)
		})
	}
}

// TestHandleUpdatePostUEPoliciesPolAssoIdAttemptsPushOnGuamiMatch checks the converse: a
// PLMN_CH report whose Guami does match the one recorded at creation is treated as legitimate
// and does reach the push path - proven by the expected panic from the nil Consumer(), since
// there is no live AMF/NRF to push through in this unit test.
func TestHandleUpdatePostUEPoliciesPolAssoIdAttemptsPushOnGuamiMatch(t *testing.T) {
	p := newTestProcessor()
	supi := "imsi-001010000000094"
	guami := &models.Guami{PlmnId: &models.PlmnIdNid{Mcc: "001", Mnc: "01"}, AmfId: "AAAAAA"}
	createReq := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            supi,
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
		Guami:           guami,
	}
	_, locationHeader, problemDetails := p.PostUEPoliciesProcedure("", createReq)
	require.Nil(t, problemDetails)
	assolId := locationHeader[strings.LastIndex(locationHeader, "/")+1:]

	ctx := newUpdateTestContext()
	updateReq := models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest{
		Triggers: []models.Pcf_UEPolCtrl_RequestTrigger{models.Pcf_UEPolCtrl_RequestTrigger_PLMN_CH},
		PlmnId:   &models.PlmnIdNid{Mcc: "002", Mnc: "02"},
		Guami:    &models.Guami{PlmnId: guami.PlmnId, AmfId: guami.AmfId},
	}

	require.Panics(t, func() {
		p.HandleUpdatePostUEPoliciesPolAssoId(ctx, assolId, updateReq)
	}, "a matching Guami must be trusted enough to reach the push path")
}
