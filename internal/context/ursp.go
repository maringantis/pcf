package context

import (
	"encoding/binary"
	"fmt"

	"github.com/free5gc/nas/ie"
)

// TS 24.501 Table D.6.1.1: UE policy delivery service message type.
const uePolicyMsgIdManageUEPolicyCommand = 0x01

// TS 24.526 clause 5.2: traffic descriptor component type identifiers.
const (
	tdComponentMatchAll        = 0x01
	tdComponentDestinationFQDN = 0x91
)

// TS 24.526 clause 5.2: route selection descriptor component type identifiers.
const (
	rsdComponentSNSSAI              = 0x02
	rsdComponentDNN                 = 0x04
	rsdComponentPreferredAccessType = 0x10
)

// TS 24.501 Table D.6.2.1: UE policy part type.
const uePolicyPartTypeURSP = 0x01

// appendLV16 appends a 2-octet big-endian length followed by contents.
func appendLV16(b []byte, contents []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(contents)))
	return append(b, contents...)
}

// RouteSelectionDescriptor is one route selection descriptor within a URSP rule (TS 24.526
// clause 5.2, Figure 5.2.4): its own precedence plus the S-NSSAI/DNN it steers matching
// traffic to, and an optional preferred access type.
type RouteSelectionDescriptor struct {
	Precedence uint8
	SNSSAI     ie.SNSSAI
	DNN        string
	// PreferredAccessType is the TS 24.501 clause 9.11.2.1A access type IE value (1 = 3GPP
	// access, 2 = non-3GPP access) for the optional "preferred access type" RSD component.
	// Zero omits the component entirely - 0 is not a valid access type IE value.
	PreferredAccessType uint8
}

// buildRouteSelectionDescriptor builds one route selection descriptor (Figure 5.2.4): length,
// precedence, length of contents, contents.
func buildRouteSelectionDescriptor(rsd RouteSelectionDescriptor) ([]byte, error) {
	snssaiRaw, err := rsd.SNSSAI.MarshalBinary() // SST(+SD); no mapped HPLMN fields, excluded by TS 24.526 5.2
	if err != nil {
		return nil, err
	}

	dnnRaw, err := (&ie.DNN{Value: rsd.DNN}).MarshalBinary()
	if err != nil {
		return nil, err
	}

	var rsdContents []byte
	rsdContents = append(rsdContents, rsdComponentSNSSAI, byte(len(snssaiRaw)))
	rsdContents = append(rsdContents, snssaiRaw...)
	rsdContents = append(rsdContents, rsdComponentDNN, byte(len(dnnRaw)))
	rsdContents = append(rsdContents, dnnRaw...)

	if rsd.PreferredAccessType != 0 {
		accessTypeRaw, err := (&ie.AccessType{Value: rsd.PreferredAccessType}).MarshalBinary()
		if err != nil {
			return nil, err
		}
		// The component value is the single preferred access type octet, with no length field.
		rsdContents = append(rsdContents, rsdComponentPreferredAccessType)
		rsdContents = append(rsdContents, accessTypeRaw...)
	}

	// route selection descriptor (Figure 5.2.4): length, precedence, length of contents, contents
	var out []byte
	out = binary.BigEndian.AppendUint16(out, uint16(1+2+len(rsdContents)))
	out = append(out, rsd.Precedence)
	out = appendLV16(out, rsdContents)
	return out, nil
}

// buildURSPRule builds one URSP rule (TS 24.526 clause 5.2, figures 5.2.2-5.2.4): a match-all
// traffic descriptor and one or more route selection descriptors. Figure 5.2.3 shows the route
// selection descriptor list as a plain concatenation of complete RSDs - no extra wrapper beyond
// the list's own length field. Phase 1/2a scope: no additional indications octet, no location
// criteria or time window.
func buildURSPRule(precedence uint8, rsds []RouteSelectionDescriptor) ([]byte, error) {
	return buildURSPRuleWithTD(precedence, []byte{tdComponentMatchAll}, rsds)
}

// buildFQDNTrafficDescriptor builds a traffic descriptor of one destination FQDN component: type, one octet
// length, and the FQDN encoded as in clause 28.3.2.1 of TS 23.003 (TS 24.526 clause 5.2).
func buildFQDNTrafficDescriptor(fqdn string) ([]byte, error) {
	if fqdn == "" {
		return nil, fmt.Errorf("destination FQDN is empty")
	}
	raw, err := (&ie.DNN{Value: fqdn}).MarshalBinary()
	if err != nil {
		return nil, err
	}
	if len(raw) > 0xff {
		return nil, fmt.Errorf("destination FQDN %q encodes to %d octets, at most 255", fqdn, len(raw))
	}
	return append([]byte{tdComponentDestinationFQDN, byte(len(raw))}, raw...), nil
}

func buildURSPRuleWithTD(
	precedence uint8, trafficDescriptor []byte, rsds []RouteSelectionDescriptor,
) ([]byte, error) {
	var rsdList []byte
	for _, rsd := range rsds {
		encoded, err := buildRouteSelectionDescriptor(rsd)
		if err != nil {
			return nil, err
		}
		rsdList = append(rsdList, encoded...)
	}

	// URSP rule (Figure 5.2.2): length, precedence, length of TD, TD, length of RSD list, RSD list
	tdLen := len(trafficDescriptor)
	var rule []byte
	rule = binary.BigEndian.AppendUint16(rule, uint16(1+2+tdLen+2+len(rsdList)))
	rule = append(rule, precedence)
	rule = appendLV16(rule, trafficDescriptor)
	rule = appendLV16(rule, rsdList)
	return rule, nil
}

// BuildStaticSliceSteeringURSPCommand builds a MANAGE UE POLICY COMMAND message (TS 24.501
// Annex D.5.1) carrying one URSP rule that steers all traffic (match-all) via the given route
// selection descriptors, via a single UE policy section identified by upsc, for the PLMN given
// by plmnMCC/plmnMNC.
//
// Phase 1/2a scope only: one static rule, one PLMN, one UPSC, no dynamic per-subscriber rule
// generation, and no MANAGE UE POLICY COMMAND REJECT handling - pti is a fixed value, not
// tracked for retransmission (TS 24.501 clause D.2.1 abnormal cases are out of scope).
func BuildStaticSliceSteeringURSPCommand(
	pti uint8, upsc uint16, plmnMCC, plmnMNC string, rsds []RouteSelectionDescriptor,
) ([]byte, error) {
	rule, err := buildURSPRule(0, rsds)
	if err != nil {
		return nil, err
	}
	return buildManageUEPolicyCommand(pti, upsc, plmnMCC, plmnMNC, rule)
}

// BuildGeoSatelliteURSPCommand builds the MANAGE UE POLICY COMMAND of BuildStaticSliceSteeringURSPCommand with a
// URSP rule added for services deployed on a GEO satellite (TS 23.501 clause 5.43.2): traffic to geo.FQDN is steered
// to geo.SNSSAI and geo.DNN, ahead of the match-all rule steering the rest to rsds.
func BuildGeoSatelliteURSPCommand(
	pti uint8, upsc uint16, plmnMCC, plmnMNC string, geo GeoSatelliteRule, rsds []RouteSelectionDescriptor,
) ([]byte, error) {
	trafficDescriptor, err := buildFQDNTrafficDescriptor(geo.FQDN)
	if err != nil {
		return nil, err
	}
	// a lower precedence value is a higher precedence, and the rule matching all traffic comes last
	geoRule, err := buildURSPRuleWithTD(0, trafficDescriptor,
		[]RouteSelectionDescriptor{{SNSSAI: geo.SNSSAI, DNN: geo.DNN}})
	if err != nil {
		return nil, err
	}
	matchAllRule, err := buildURSPRule(1, rsds)
	if err != nil {
		return nil, err
	}
	return buildManageUEPolicyCommand(pti, upsc, plmnMCC, plmnMNC, append(geoRule, matchAllRule...))
}

// buildManageUEPolicyCommand wraps the URSP rules, concatenated, in a MANAGE UE POLICY COMMAND message.
func buildManageUEPolicyCommand(pti uint8, upsc uint16, plmnMCC, plmnMNC string, rule []byte) ([]byte, error) {
	// UE policy part (Figure D.6.2.7): length, spare(4)+type(4), contents.
	// Length covers the type octet and the contents (TS 24.501 Annex D.6.2 NOTE 2).
	part := binary.BigEndian.AppendUint16(nil, uint16(1+len(rule)))
	part = append(part, uePolicyPartTypeURSP)
	part = append(part, rule...)

	// instruction (Figure D.6.2.5): length, UPSC, UE policy section contents (one or more parts)
	var instruction []byte
	upscAndSection := binary.BigEndian.AppendUint16(nil, upsc)
	upscAndSection = append(upscAndSection, part...)
	instruction = binary.BigEndian.AppendUint16(instruction, uint16(len(upscAndSection)))
	instruction = append(instruction, upscAndSection...)

	// UE policy section management sublist (Figure D.6.2.3): length, PLMN (3 octets BCD), instructions
	plmn := make([]byte, 3)
	plmnId := ie.PlmnId{MCC: plmnMCC, MNC: plmnMNC}
	if err := plmnId.MarshalBinary(plmn); err != nil {
		return nil, err
	}
	sublistContents := append(append([]byte{}, plmn...), instruction...)
	var sublist []byte
	sublist = binary.BigEndian.AppendUint16(sublist, uint16(len(sublistContents)))
	sublist = append(sublist, sublistContents...)

	// MANAGE UE POLICY COMMAND message content (Table D.5.1.1.1): PTI, message identity,
	// UE policy section management list (LV-E: no IEI in this message, just length+contents).
	msg := []byte{pti, uePolicyMsgIdManageUEPolicyCommand}
	msg = appendLV16(msg, sublist)
	return msg, nil
}
