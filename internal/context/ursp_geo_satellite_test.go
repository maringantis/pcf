package context

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/nas/ie"
)

// TestBuildGeoSatelliteURSPCommand checks the encoder byte-for-byte against hand-computed TS 24.501 Annex D.5.1 and
// TS 24.526 clause 5.2 encoding for pti=1, upsc=1, PLMN 001/01, a rule steering traffic to "sat.example" to
// S-NSSAI{SST:1, SD:"000002"} and DNN "sat-edge", ahead of the match-all rule to S-NSSAI{SST:1, SD:"000001"} and
// DNN "internet".
func TestBuildGeoSatelliteURSPCommand(t *testing.T) {
	geo := GeoSatelliteRule{
		FQDN: "sat.example", SNSSAI: ie.SNSSAI{SST: 1, SD: "000002"}, DNN: "sat-edge",
	}
	rsds := []RouteSelectionDescriptor{{SNSSAI: ie.SNSSAI{SST: 1, SD: "000001"}, DNN: "internet"}}
	got, err := BuildGeoSatelliteURSPCommand(1, 1, "001", "01", geo, rsds)
	require.NoError(t, err)

	want := []byte{
		0x01, 0x01, // PTI, MANAGE UE POLICY COMMAND message identity
		0x00, 0x55, // length of UE policy section management list contents (85)
		0x00, 0x53, // length of UE policy section management sublist (83)
		0x00, 0xF1, 0x10, // PLMN 001/01
		0x00, 0x4E, // instruction contents length (78)
		0x00, 0x01, // UPSC = 1
		0x00, 0x4A, // UE policy part contents length (74)
		0x01, // UE policy part type = URSP

		0x00, 0x29, // length of URSP rule (41)
		0x00,       // precedence value of URSP rule: the highest
		0x00, 0x0E, // length of traffic descriptor (14)
		0x91, 0x0C, // destination FQDN component type, FQDN length field (12)
		0x03, 's', 'a', 't', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', // FQDN labels
		0x00, 0x16, // length of route selection descriptor list (22)
		0x00, 0x14, // length of route selection descriptor (20)
		0x00,       // precedence value of route selection descriptor
		0x00, 0x11, // length of route selection descriptor contents (17)
		0x02, 0x04, // S-NSSAI component type, S-NSSAI length field (4)
		0x01, 0x00, 0x00, 0x02, // SST=1, SD=000002
		0x04, 0x09, // DNN component type, DNN length field (9)
		0x08, 's', 'a', 't', '-', 'e', 'd', 'g', 'e', // APN label length (8) + "sat-edge"

		0x00, 0x1C, // length of URSP rule (28)
		0x01,       // precedence value of URSP rule: after the satellite rule
		0x00, 0x01, // length of traffic descriptor (1)
		0x01,       // traffic descriptor component type = match-all
		0x00, 0x16, // length of route selection descriptor list (22)
		0x00, 0x14, // length of route selection descriptor (20)
		0x00,       // precedence value of route selection descriptor
		0x00, 0x11, // length of route selection descriptor contents (17)
		0x02, 0x04, // S-NSSAI component type, S-NSSAI length field (4)
		0x01, 0x00, 0x00, 0x01, // SST=1, SD=000001
		0x04, 0x09, // DNN component type, DNN length field (9)
		0x08, 'i', 'n', 't', 'e', 'r', 'n', 'e', 't', // APN label length (8) + "internet"
	}
	require.Equal(t, want, got)
}

func TestBuildGeoSatelliteURSPCommandRejectsInvalidFQDN(t *testing.T) {
	geo := GeoSatelliteRule{FQDN: "", SNSSAI: ie.SNSSAI{SST: 1, SD: "000002"}, DNN: "sat-edge"}
	rsds := []RouteSelectionDescriptor{{SNSSAI: ie.SNSSAI{SST: 1, SD: "000001"}, DNN: "internet"}}
	_, err := BuildGeoSatelliteURSPCommand(1, 1, "001", "01", geo, rsds)
	require.Error(t, err)

	geo.FQDN = "sat.example"
	geo.SNSSAI = ie.SNSSAI{SST: 0}
	_, err = BuildGeoSatelliteURSPCommand(1, 1, "001", "01", geo, rsds)
	require.Error(t, err)
}
