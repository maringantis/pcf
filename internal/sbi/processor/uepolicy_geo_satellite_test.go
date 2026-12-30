package processor

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
)

func withGeoSatelliteRule(t *testing.T, rule *pcf_context.GeoSatelliteRule) {
	t.Helper()
	// Not run in parallel: PCFContext is shared by the package.
	self := pcf_context.GetSelf()
	old := self.GeoSatelliteRule
	t.Cleanup(func() { self.GeoSatelliteRule = old })
	self.GeoSatelliteRule = rule
}

func testGeoSatelliteRule() *pcf_context.GeoSatelliteRule {
	return &pcf_context.GeoSatelliteRule{
		FQDN: "sat.example", SNSSAI: ie.SNSSAI{SST: 1, SD: "000002"}, DNN: "sat-edge",
	}
}

// The URSP carries the rule for services deployed on a GEO satellite only for a GEO satellite backhaul and a
// configured rule (TS 23.501 clause 5.43.2).
func TestBuildUePolicyGeoSatellite(t *testing.T) {
	p := newTestProcessor()
	self := pcf_context.GetSelf()
	rsds := []pcf_context.RouteSelectionDescriptor{{SNSSAI: self.GetNtnSliceSNSSAI(), DNN: self.GetNtnSliceDNN()}}
	static, err := pcf_context.BuildStaticSliceSteeringURSPCommand(ntnPolicyPTI, ntnPolicyUPSC, "001", "01", rsds)
	require.NoError(t, err)
	geoRule := testGeoSatelliteRule()
	withGeo, err := pcf_context.BuildGeoSatelliteURSPCommand(ntnPolicyPTI, ntnPolicyUPSC, "001", "01", *geoRule, rsds)
	require.NoError(t, err)
	require.NotEqual(t, static, withGeo)

	tests := []struct {
		name     string
		rule     *pcf_context.GeoSatelliteRule
		category models.SatelliteBackhaulCategory
		want     []byte
	}{
		{"GEO with a configured rule", geoRule, models.SatelliteBackhaulCategory_GEO, withGeo},
		{"GEO without a configured rule", nil, models.SatelliteBackhaulCategory_GEO, static},
		{"LEO with a configured rule", geoRule, models.SatelliteBackhaulCategory_LEO, static},
		{"non-satellite with a configured rule", geoRule, models.SatelliteBackhaulCategory_NON_SATELLITE, static},
		{"no category with a configured rule", geoRule, "", static},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withGeoSatelliteRule(t, tt.rule)
			got, err := p.buildUePolicy("001", "01", tt.category)
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestPostUEPoliciesProcedureGeoSatelliteCategory(t *testing.T) {
	p := newTestProcessor()
	withGeoSatelliteRule(t, testGeoSatelliteRule())
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:                "imsi-001010000000201",
		NotificationUri:     "http://amf.example.com/callback",
		ServingPlmn:         &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
		SatBackhaulCategory: models.SatelliteBackhaulCategory_GEO,
	}
	resp, _, problemDetails := p.PostUEPoliciesProcedure("", req)
	require.Nil(t, problemDetails)

	val, ok := pcf_context.GetSelf().UePool.Load(req.Supi)
	require.True(t, ok)
	for _, data := range val.(*pcf_context.UeContext).UEPolicyData {
		require.Equal(t, models.SatelliteBackhaulCategory_GEO, data.SatBackhaulCategory)
		want, err := p.buildUePolicy("001", "01", models.SatelliteBackhaulCategory_GEO)
		require.NoError(t, err)
		require.Equal(t, want, data.UePolicy)
	}
	require.NotEmpty(t, resp.UePolicy)
}

func geoSatelliteAssociation(t *testing.T, p *Processor, supi string) (*pcf_context.UeContext,
	*pcf_context.UeUEPolicyData, string, *models.Guami,
) {
	t.Helper()
	guami := &models.Guami{PlmnId: &models.PlmnIdNid{Mcc: "001", Mnc: "01"}, AmfId: "AAAAAA"}
	_, locationHeader, problemDetails := p.PostUEPoliciesProcedure("", models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            supi,
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
		Guami:           guami,
	})
	require.Nil(t, problemDetails)
	assolId := locationHeader[strings.LastIndex(locationHeader, "/")+1:]
	val, ok := pcf_context.GetSelf().UePool.Load(supi)
	require.True(t, ok)
	ue := val.(*pcf_context.UeContext)
	return ue, ue.GetUeUEPolicyData(assolId), assolId, guami
}

// A reported change of the satellite backhaul category re-evaluates the URSP, under the same Guami check as a
// change of PLMN. Reaching the push is proven by the panic of the nil Consumer(), as in the PLMN_CH test.
func TestHandleUpdatePostUEPoliciesPolAssoIdSatCategoryChg(t *testing.T) {
	p := newTestProcessor()
	withGeoSatelliteRule(t, testGeoSatelliteRule())
	satChg := []models.Pcf_UEPolCtrl_RequestTrigger{models.Pcf_UEPolCtrl_RequestTrigger_SAT_CATEGORY_CHG}

	t.Run("matching Guami", func(t *testing.T) {
		ue, data, assolId, guami := geoSatelliteAssociation(t, p, "imsi-001010000000202")
		before := append([]byte{}, data.UePolicy...)
		require.Panics(t, func() {
			p.HandleUpdatePostUEPoliciesPolAssoId(newUpdateTestContext(), assolId,
				models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest{
					Triggers:            satChg,
					SatBackhaulCategory: models.SatelliteBackhaulCategory_GEO,
					Guami:               &models.Guami{PlmnId: guami.PlmnId, AmfId: guami.AmfId},
				})
		})
		ue.UEPolicyMu.Lock()
		defer ue.UEPolicyMu.Unlock()
		require.Equal(t, models.SatelliteBackhaulCategory_GEO, data.SatBackhaulCategory)
		want, err := p.buildUePolicy("001", "01", models.SatelliteBackhaulCategory_GEO)
		require.NoError(t, err)
		require.Equal(t, want, data.UePolicy)
		require.NotEqual(t, before, data.UePolicy)
	})

	for name, updateGuami := range map[string]*models.Guami{
		"no Guami": nil,
		"Guami mismatch": {
			PlmnId: &models.PlmnIdNid{Mcc: "002", Mnc: "02"}, AmfId: "BBBBBB",
		},
	} {
		t.Run(name, func(t *testing.T) {
			ue, data, assolId, _ := geoSatelliteAssociation(t, p, "imsi-001010000000203")
			before := append([]byte{}, data.UePolicy...)
			p.HandleUpdatePostUEPoliciesPolAssoId(newUpdateTestContext(), assolId,
				models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest{
					Triggers:            satChg,
					SatBackhaulCategory: models.SatelliteBackhaulCategory_GEO,
					Guami:               updateGuami,
				})
			ue.UEPolicyMu.Lock()
			defer ue.UEPolicyMu.Unlock()
			require.Empty(t, data.SatBackhaulCategory)
			require.Equal(t, before, data.UePolicy)
		})
	}
}
