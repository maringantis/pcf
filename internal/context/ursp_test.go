package context

import (
	"testing"

	"github.com/free5gc/nas/ie"
	"github.com/stretchr/testify/require"
)

// TestBuildStaticSliceSteeringURSPCommand checks the encoder byte-for-byte against hand-computed
// TS 24.501 Annex D.5.1/D.6.2 and TS 24.526 clause 5.2 encoding for:
//
//	pti=1, upsc=1, PLMN 001/01, S-NSSAI{SST:1, SD:"000001"}, DNN "internet".
func TestBuildStaticSliceSteeringURSPCommand(t *testing.T) {
	rsds := []RouteSelectionDescriptor{
		{SNSSAI: ie.SNSSAI{SST: 1, SD: "000001"}, DNN: "internet"},
	}
	got, err := BuildStaticSliceSteeringURSPCommand(1, 1, "001", "01", rsds)
	require.NoError(t, err)

	want := []byte{
		0x01, 0x01, // PTI, MANAGE UE POLICY COMMAND message identity
		0x00, 0x2B, // length of UE policy section management list contents (43)
		0x00, 0x29, // length of UE policy section management sublist (41)
		0x00, 0xF1, 0x10, // PLMN 001/01 (MCC digit2|digit1, MNC digit3|MCC digit3, MNC digit2|digit1)
		0x00, 0x24, // instruction contents length (36)
		0x00, 0x01, // UPSC = 1
		0x00, 0x20, // UE policy part contents length (32)
		0x01,       // UE policy part type = URSP
		0x00, 0x1D, // length of URSP rule (29)
		0x00,       // precedence value of URSP rule
		0x00, 0x01, // length of traffic descriptor (1)
		0x01,       // traffic descriptor component type = match-all
		0x00, 0x17, // length of route selection descriptor list (23)
		0x00, 0x15, // length of route selection descriptor (21)
		0x00,       // precedence value of route selection descriptor
		0x00, 0x12, // length of route selection descriptor contents (18)
		0x02, 0x05, // S-NSSAI component type, S-NSSAI length field (5)
		0x04, 0x01, 0x00, 0x00, 0x01, // length of S-NSSAI contents (4), SST=1, SD=000001
		0x04, 0x09, // DNN component type, DNN length field (9)
		0x08, 'i', 'n', 't', 'e', 'r', 'n', 'e', 't', // APN label length (8) + "internet"
	}
	require.Equal(t, want, got)
}

func TestBuildURSPRuleRejectsInvalidSNSSAI(t *testing.T) {
	rsds := []RouteSelectionDescriptor{{SNSSAI: ie.SNSSAI{SST: 0}, DNN: "internet"}}
	_, err := buildURSPRule(0, rsds)
	require.Error(t, err)
}

// TestBuildURSPRuleMultipleRouteSelectionDescriptors checks that the route selection
// descriptor list (Figure 5.2.3) is a plain concatenation of each complete, independently
// byte-exact RSD (Figure 5.2.4) - no extra wrapper beyond the list's own length field.
func TestBuildURSPRuleMultipleRouteSelectionDescriptors(t *testing.T) {
	rsd1 := RouteSelectionDescriptor{
		Precedence: 0,
		SNSSAI:     ie.SNSSAI{SST: 1, SD: "000001"},
		DNN:        "internet",
	}
	rsd2 := RouteSelectionDescriptor{
		Precedence: 1,
		SNSSAI:     ie.SNSSAI{SST: 10, SD: "000001"},
		DNN:        "ntn-backhaul",
	}

	// rsd1 alone, independently verified against TestBuildStaticSliceSteeringURSPCommand's
	// hand-computed bytes for the same S-NSSAI/DNN.
	rsd1Bytes, err := buildRouteSelectionDescriptor(rsd1)
	require.NoError(t, err)
	require.Equal(t, []byte{
		0x00, 0x15, // length of route selection descriptor (21)
		0x00,       // precedence value of route selection descriptor
		0x00, 0x12, // length of route selection descriptor contents (18)
		0x02, 0x05, // S-NSSAI component type, S-NSSAI length field (5)
		0x04, 0x01, 0x00, 0x00, 0x01, // length of S-NSSAI contents (4), SST=1, SD=000001
		0x04, 0x09, // DNN component type, DNN length field (9)
		0x08, 'i', 'n', 't', 'e', 'r', 'n', 'e', 't', // APN label length (8) + "internet"
	}, rsd1Bytes)

	rsd2Bytes, err := buildRouteSelectionDescriptor(rsd2)
	require.NoError(t, err)
	require.Equal(t, []byte{
		0x00, 0x19, // length of route selection descriptor (25)
		0x01,       // precedence value of route selection descriptor
		0x00, 0x16, // length of route selection descriptor contents (22)
		0x02, 0x05, // S-NSSAI component type, S-NSSAI length field (5)
		0x04, 0x0A, 0x00, 0x00, 0x01, // length of S-NSSAI contents (4), SST=10, SD=000001
		0x04, 0x0D, // DNN component type, DNN length field (13)
		0x0C, 'n', 't', 'n', '-', 'b', 'a', 'c', 'k', 'h', 'a', 'u', 'l', // APN label length (12) + "ntn-backhaul"
	}, rsd2Bytes)

	rule, err := buildURSPRule(0, []RouteSelectionDescriptor{rsd1, rsd2})
	require.NoError(t, err)

	trafficDescriptor := []byte{0x01} // match-all
	rsdList := append(append([]byte{}, rsd1Bytes...), rsd2Bytes...)
	wantRuleLen := 1 + 2 + len(trafficDescriptor) + 2 + len(rsdList)

	var want []byte
	want = append(want, byte(wantRuleLen>>8), byte(wantRuleLen))
	want = append(want, 0) // rule precedence
	want = append(want, byte(len(trafficDescriptor)>>8), byte(len(trafficDescriptor)))
	want = append(want, trafficDescriptor...)
	want = append(want, byte(len(rsdList)>>8), byte(len(rsdList)))
	want = append(want, rsdList...)

	require.Equal(t, want, rule)
}

// TestBuildRouteSelectionDescriptorThreeRSDsConcatenatePlainly checks a 3-RSD rule's list is
// exactly the three RSDs' bytes back to back, with no interleaved framing.
func TestBuildRouteSelectionDescriptorThreeRSDsConcatenatePlainly(t *testing.T) {
	rsds := []RouteSelectionDescriptor{
		{Precedence: 0, SNSSAI: ie.SNSSAI{SST: 1, SD: "000001"}, DNN: "internet"},
		{Precedence: 1, SNSSAI: ie.SNSSAI{SST: 2, SD: "000002"}, DNN: "ims"},
		{Precedence: 2, SNSSAI: ie.SNSSAI{SST: 10, SD: "000001"}, DNN: "ntn-backhaul"},
	}

	var wantRsdList []byte
	for _, rsd := range rsds {
		b, err := buildRouteSelectionDescriptor(rsd)
		require.NoError(t, err)
		wantRsdList = append(wantRsdList, b...)
	}

	rule, err := buildURSPRule(5, rsds)
	require.NoError(t, err)

	// Rule precedence (byte after the 2-byte rule length) must be 5, and the RSD list must be
	// exactly the tail of the rule (after rule-length, precedence, TD-length, TD, RSD-list-length).
	require.Equal(t, byte(5), rule[2])
	require.True(t, len(rule) >= len(wantRsdList))
	require.Equal(t, wantRsdList, rule[len(rule)-len(wantRsdList):])
}

// TestBuildRouteSelectionDescriptorPreferredAccessType checks the optional "preferred access
// type" RSD component (TS 24.526 clause 5.2 / TS 24.501 clause 9.11.2.1A) is appended only when
// PreferredAccessType is non-zero, and encodes the access type value into bits 2-1 of its one
// octet value field (01 = 3GPP access, 10 = non-3GPP access).
func TestBuildRouteSelectionDescriptorPreferredAccessType(t *testing.T) {
	base := RouteSelectionDescriptor{SNSSAI: ie.SNSSAI{SST: 1, SD: "000001"}, DNN: "internet"}

	withoutAccessType, err := buildRouteSelectionDescriptor(base)
	require.NoError(t, err)
	require.Equal(t, []byte{
		0x00, 0x15, // length of route selection descriptor (21)
		0x00,       // precedence value of route selection descriptor
		0x00, 0x12, // length of route selection descriptor contents (18)
		0x02, 0x05, // S-NSSAI component type, S-NSSAI length field (5)
		0x04, 0x01, 0x00, 0x00, 0x01, // length of S-NSSAI contents (4), SST=1, SD=000001
		0x04, 0x09, // DNN component type, DNN length field (9)
		0x08, 'i', 'n', 't', 'e', 'r', 'n', 'e', 't', // APN label length (8) + "internet"
	}, withoutAccessType)

	threeGPP := base
	threeGPP.PreferredAccessType = 1 // 3GPP access
	withThreeGPP, err := buildRouteSelectionDescriptor(threeGPP)
	require.NoError(t, err)
	require.Equal(t, []byte{
		0x00, 0x18, // length of route selection descriptor (24 = 21 + 3-byte component)
		0x00,       // precedence value of route selection descriptor
		0x00, 0x15, // length of route selection descriptor contents (21 = 18 + 3)
		0x02, 0x05,
		0x04, 0x01, 0x00, 0x00, 0x01,
		0x04, 0x09,
		0x08, 'i', 'n', 't', 'e', 'r', 'n', 'e', 't',
		0x10, 0x01, 0x01, // preferred access type component type, length (1), value (3GPP access = 01)
	}, withThreeGPP)

	nonThreeGPP := base
	nonThreeGPP.PreferredAccessType = 2 // non-3GPP access
	withNonThreeGPP, err := buildRouteSelectionDescriptor(nonThreeGPP)
	require.NoError(t, err)
	require.Equal(t, byte(0x02), withNonThreeGPP[len(withNonThreeGPP)-1])
	require.NotEqual(t, withThreeGPP, withNonThreeGPP)
}
