package processor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
)

func satCategorySubscription() models.Pcf_PolAuth_EventsSubscReqData {
	return models.Pcf_PolAuth_EventsSubscReqData{
		Events: []models.Pcf_PolAuth_AfEventSubscription{{
			Event:       models.Pcf_PolAuth_AfEvent_SAT_CATEGORY_CHG,
			NotifMethod: models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION,
		}},
		NotifUri: aniTestAfURL,
	}
}

func subscribeSatCategory(t *testing.T, suppFeat string, category models.SatelliteBackhaulCategory,
) (*pcf_context.AppSessionData, models.Pcf_PolAuth_EventsSubscPutData) {
	t.Helper()
	p, appSession := newAniTestSession(t, "", suppFeat)
	appSession.SmPolicyData.PolicyContext.SatBackhaulCategory = category

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	p.HandleUpdateEventsSubscContext(c, aniTestAppSessionID, satCategorySubscription())

	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var resp models.Pcf_PolAuth_EventsSubscPutData
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	return appSession, resp
}

// TS 29.514: an AF that subscribes to SAT_CATEGORY_CHG is told the current category, and the SM policy trigger is
// armed so that the SMF reports the changes.
func TestEventsSubscSatCategoryChgReportsCurrentCategory(t *testing.T) {
	tests := []struct {
		name     string
		category models.SatelliteBackhaulCategory
		want     models.SatelliteBackhaulCategory
	}{
		{"GEO", models.SatelliteBackhaulCategory_GEO, models.SatelliteBackhaulCategory_GEO},
		{"LEO", models.SatelliteBackhaulCategory_LEO, models.SatelliteBackhaulCategory_LEO},
		{"no category is non-satellite", "", models.SatelliteBackhaulCategory_NON_SATELLITE},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			appSession, resp := subscribeSatCategory(t, satFeat, tt.category)

			require.Equal(t, tt.want, resp.SatBackhaulCategory)
			require.Len(t, resp.EvNotifs, 1)
			require.Equal(t, models.Pcf_PolAuth_AfEvent_SAT_CATEGORY_CHG, resp.EvNotifs[0].Event)
			require.Contains(t, appSession.Events, models.Pcf_PolAuth_AfEvent_SAT_CATEGORY_CHG)
			require.Contains(t, appSession.SmPolicyData.PolicyDecision.PolicyCtrlReqTriggers,
				models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SAT_CATEGORY_CHG)
		})
	}
}

// Without the feature the SMF does not report the category, so nothing is reported or armed.
func TestEventsSubscSatCategoryChgNotNegotiated(t *testing.T) {
	appSession, resp := subscribeSatCategory(t, "3fff", models.SatelliteBackhaulCategory_GEO)

	require.Empty(t, resp.SatBackhaulCategory)
	require.Empty(t, resp.EvNotifs)
	require.NotContains(t, appSession.SmPolicyData.PolicyDecision.PolicyCtrlReqTriggers,
		models.Pcf_SMPolCtrl_PolicyControlRequestTrigger_SAT_CATEGORY_CHG)
}

func subscribedSatAppSession(t *testing.T, events ...models.Pcf_PolAuth_AfEvent) {
	t.Helper()
	val, ok := pcf_context.GetSelf().AppSessionPool.Load(ruleReportAppSessID)
	require.True(t, ok)
	appSession := val.(*pcf_context.AppSessionData)
	appSession.Events = make(map[models.Pcf_PolAuth_AfEvent]models.Pcf_PolAuth_AfNotifMethod)
	for _, event := range events {
		appSession.Events[event] = models.Pcf_PolAuth_AfNotifMethod_EVENT_DETECTION
	}
}

// A change of the backhaul category reaches the AFs subscribed to SAT_CATEGORY_CHG, with the category it changed to.
func TestSMPolicyUpdateSatCategoryChgNotifiesSubscribedAf(t *testing.T) {
	tests := []struct {
		name     string
		category models.SatelliteBackhaulCategory
		want     models.SatelliteBackhaulCategory
	}{
		{"GEO", models.SatelliteBackhaulCategory_GEO, models.SatelliteBackhaulCategory_GEO},
		{"back to terrestrial", "", models.SatelliteBackhaulCategory_NON_SATELLITE},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, _ := newSatBackhaulTestPCF(t, satFeat)
			subscribedSatAppSession(t, models.Pcf_PolAuth_AfEvent_SAT_CATEGORY_CHG)
			openapi.InterceptInnerHttp2Client(t, false)
			t.Cleanup(gock.Off)
			af := interceptAfRequests(t)

			w := updateSatSmPolicy(t, p, satCategoryUpdate(tt.category))
			require.Less(t, w.Code, http.StatusBadRequest, w.Body.String())

			require.Eventually(t, func() bool { return len(af.received()) == 1 }, 2*time.Second, 10*time.Millisecond)
			af.mu.Lock()
			defer af.mu.Unlock()
			require.Equal(t, tt.want, af.notification.SatBackhaulCategory)
			require.Len(t, af.notification.EvNotifs, 1)
			require.Equal(t, models.Pcf_PolAuth_AfEvent_SAT_CATEGORY_CHG, af.notification.EvNotifs[0].Event)
		})
	}
}

func TestSMPolicyUpdateSatCategoryChgSkipsUnsubscribedAf(t *testing.T) {
	p, _ := newSatBackhaulTestPCF(t, satFeat)
	subscribedSatAppSession(t, models.Pcf_PolAuth_AfEvent_PLMN_CHG)
	openapi.InterceptInnerHttp2Client(t, false)
	t.Cleanup(gock.Off)
	af := interceptAfRequests(t)

	w := updateSatSmPolicy(t, p, satCategoryUpdate(models.SatelliteBackhaulCategory_GEO))
	require.Less(t, w.Code, http.StatusBadRequest, w.Body.String())

	require.Never(t, func() bool { return len(af.received()) > 0 }, 300*time.Millisecond, 10*time.Millisecond)
}
