package gtpv2

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

// IE represents a single GTPv2-C Information Element (TS 29.274 §8.1).
// Wire format: [type:1][length:2][instance:1][value:N]
type IE struct {
	Type     uint8
	Instance uint8
	Value    []byte
}

// EncodeIEs serialises a slice of IEs into wire format.
func EncodeIEs(ies []IE) []byte {
	var buf []byte
	for _, ie := range ies {
		hdr := make([]byte, 4)
		hdr[0] = ie.Type
		binary.BigEndian.PutUint16(hdr[1:3], uint16(len(ie.Value)))
		hdr[3] = ie.Instance & 0x0F
		buf = append(buf, hdr...)
		buf = append(buf, ie.Value...)
	}
	return buf
}

// DecodeIEs parses the IE section of a GTPv2-C message body.
func DecodeIEs(b []byte) ([]IE, error) {
	var ies []IE
	for len(b) >= 4 {
		ieType := b[0]
		length := binary.BigEndian.Uint16(b[1:3])
		instance := b[3] & 0x0F
		b = b[4:]
		if int(length) > len(b) {
			return nil, fmt.Errorf("gtpv2: IE type %d length %d exceeds remaining %d bytes", ieType, length, len(b))
		}
		val := make([]byte, length)
		copy(val, b[:length])
		ies = append(ies, IE{Type: ieType, Instance: instance, Value: val})
		b = b[length:]
	}
	if len(b) != 0 {
		return nil, fmt.Errorf("gtpv2: trailing %d byte(s) after IE section", len(b))
	}
	return ies, nil
}

// FindIE returns the first IE with the given type and instance, or nil.
func FindIE(ies []IE, ieType, instance uint8) *IE {
	for i := range ies {
		if ies[i].Type == ieType && ies[i].Instance == instance {
			return &ies[i]
		}
	}
	return nil
}

// FindGroupedIEs parses the value of a grouped IE (e.g. Bearer Context) as a sub-list.
func FindGroupedIEs(ie *IE) ([]IE, error) {
	return DecodeIEs(ie.Value)
}

// --- Per-IE encoders ---

// EncodeIMSI encodes an IMSI string (digits) as BCD with an F filler nibble if odd length.
func EncodeIMSI(imsi string) IE {
	bcd := bcdEncode(imsi)
	return IE{Type: IETypeIMSI, Instance: 0, Value: bcd}
}

// EncodeMSISDN encodes an MSISDN as TBCD digits.
// TS 29.274 §8.11 explicitly excludes the TON/NPI octet; the IE value contains
// only the actual E.164 digits.
func EncodeMSISDN(msisdn string) IE {
	return IE{Type: IETypeMSISDN, Instance: 0, Value: bcdEncode(msisdn)}
}

// EncodeRATType encodes the RAT-Type IE.
func EncodeRATType(rat uint8) IE {
	return IE{Type: IETypeRATType, Instance: 0, Value: []byte{rat}}
}

// IndicationFlags is a set of Indication IE flags (TS 29.274 §8.12,
// Figure 8.12-1). A message carries at most one Indication IE, so every flag
// that applies to it must be combined into one set and encoded once.
//
// Each flag is the bit's mask shifted into the byte of its value octet:
// octet 5 (the first value octet) is the most significant byte.
type IndicationFlags uint64

// indicationValueLen is the encoded value length. Eight octets (octets 5-12)
// match the Indication IEs the MME has always sent on S11 (reference Cisco
// captures); unknown trailing flags are zero.
const indicationValueLen = 8

func indicationFlag(octet int, mask byte) IndicationFlags {
	return IndicationFlags(mask) << (8 * (indicationValueLen - 1 - (octet - 5)))
}

var (
	// Octet 5.
	IndicationDAF = indicationFlag(5, 0x80) // Dual Address Bearer Flag
	IndicationHI  = indicationFlag(5, 0x20) // Handover Indication
	IndicationOI  = indicationFlag(5, 0x08) // Operation Indication
	// Octet 6.
	IndicationCRSI = indicationFlag(6, 0x10) // Change Reporting Support Indication
)

// Has reports whether every flag in want is set.
func (f IndicationFlags) Has(want IndicationFlags) bool { return f&want == want }

// EncodeIndication encodes one Indication IE carrying all flags in f.
// Callers omit the IE when f is zero.
func EncodeIndication(f IndicationFlags) IE {
	val := make([]byte, indicationValueLen)
	binary.BigEndian.PutUint64(val, uint64(f))
	return IE{Type: IETypeIndication, Instance: 0, Value: val}
}

// EncodeServingNetwork encodes the Serving Network IE (3-byte PLMN BCD: MCC+MNC TS 24.008 §10.5.1.13).
func EncodeServingNetwork(plmn [3]byte) IE {
	return IE{Type: IETypeServingNetwork, Instance: 0, Value: plmn[:]}
}

// EncodeAPN encodes the APN IE as DNS label format (TS 29.274 §8.6 → TS 23.003 §9.1).
func EncodeAPN(apn string) IE {
	val := encodeDNSLabels(apn)
	return IE{Type: IETypeAPN, Instance: 0, Value: val}
}

// EncodePCO encodes the Protocol Configuration Options IE. TS 29.274 §8.13
// says the value is copied from the NAS PCO value part.
func EncodePCO(pco []byte) IE {
	val := make([]byte, len(pco))
	copy(val, pco)
	return IE{Type: IETypePCO, Instance: 0, Value: val}
}

// EncodePDNType encodes the PDN Type IE.
func EncodePDNType(t uint8) IE {
	return IE{Type: IETypePDNType, Instance: 0, Value: []byte{t & 0x07}}
}

// EncodePAA encodes the PDN Address Allocation IE for an IPv4 address.
func EncodePAA(ip net.IP) IE {
	v4 := ip.To4()
	if v4 == nil {
		v4 = net.IP{0, 0, 0, 0}
	}
	val := make([]byte, 5)
	val[0] = PDNTypeIPv4
	copy(val[1:], v4)
	return IE{Type: IETypePAA, Instance: 0, Value: val}
}

// EncodeAPNRestriction encodes the APN Restriction IE (TS 29.274 §8.57).
func EncodeAPNRestriction(restriction uint8) IE {
	return IE{Type: IETypeAPNRestriction, Instance: 0, Value: []byte{restriction}}
}

// paaIPv6RequestPrefixLen is the IPv6 prefix length sent in a Create Session
// Request PAA; the address itself is unspecified (dynamic allocation).
const paaIPv6RequestPrefixLen = 64

// EncodePAARequest encodes the PAA of a Create Session Request for pdnType
// with unspecified addresses, asking the PGW to allocate them
// (TS 29.274 §8.14, Table 7.2.1-1: the PAA PDN type matches the PDN Type IE).
// Types other than IPv6 and IPv4v6 request an IPv4 address.
func EncodePAARequest(pdnType uint8) IE {
	switch pdnType {
	case PDNTypeIPv6:
		val := make([]byte, 1+1+net.IPv6len)
		val[0], val[1] = PDNTypeIPv6, paaIPv6RequestPrefixLen
		return IE{Type: IETypePAA, Instance: 0, Value: val}
	case PDNTypeIPv4v6:
		val := make([]byte, 1+1+net.IPv6len+net.IPv4len)
		val[0], val[1] = PDNTypeIPv4v6, paaIPv6RequestPrefixLen
		return IE{Type: IETypePAA, Instance: 0, Value: val}
	default:
		return EncodePAA(nil)
	}
}

// PAA is a decoded PDN Address Allocation (TS 29.274 §8.14). IPv6 holds the
// IPv6 prefix and interface identifier as sent by the PGW.
type PAA struct {
	PDNType       uint8
	IPv4          net.IP
	IPv6PrefixLen uint8
	IPv6          net.IP
}

// DecodePAAAddresses decodes an IPv4, IPv6 or IPv4v6 PAA.
func DecodePAAAddresses(ie *IE) (PAA, error) {
	if ie == nil || len(ie.Value) < 1 {
		return PAA{}, fmt.Errorf("gtpv2: nil or empty PAA IE")
	}
	v := ie.Value
	p := PAA{PDNType: v[0] & 0x07}
	switch p.PDNType {
	case PDNTypeIPv4:
		if len(v) < 1+net.IPv4len {
			return PAA{}, fmt.Errorf("gtpv2: PAA IPv4 too short (%d bytes)", len(v))
		}
		p.IPv4 = append(net.IP(nil), v[1:5]...)
	case PDNTypeIPv6:
		if len(v) < 2+net.IPv6len {
			return PAA{}, fmt.Errorf("gtpv2: PAA IPv6 too short (%d bytes)", len(v))
		}
		p.IPv6PrefixLen = v[1]
		p.IPv6 = append(net.IP(nil), v[2:18]...)
	case PDNTypeIPv4v6:
		if len(v) < 2+net.IPv6len+net.IPv4len {
			return PAA{}, fmt.Errorf("gtpv2: PAA IPv4v6 too short (%d bytes)", len(v))
		}
		p.IPv6PrefixLen = v[1]
		p.IPv6 = append(net.IP(nil), v[2:18]...)
		p.IPv4 = append(net.IP(nil), v[18:22]...)
	default:
		return PAA{}, fmt.Errorf("gtpv2: unsupported PDN type %d in PAA", p.PDNType)
	}
	return p, nil
}

// DecodePAA extracts the IPv4 address from an IPv4 or IPv4v6 PAA IE.
func DecodePAA(ie *IE) (net.IP, error) {
	p, err := DecodePAAAddresses(ie)
	if err != nil {
		return nil, err
	}
	if p.IPv4 == nil {
		return nil, fmt.Errorf("gtpv2: PAA of PDN type %d has no IPv4 address", p.PDNType)
	}
	return p.IPv4.To4(), nil
}

// EncodeAMBR encodes the Aggregate Maximum Bit Rate IE (TS 29.274 §8.7).
func EncodeAMBR(ulKbps, dlKbps uint32) IE {
	val := make([]byte, 8)
	binary.BigEndian.PutUint32(val[0:4], ulKbps)
	binary.BigEndian.PutUint32(val[4:8], dlKbps)
	return IE{Type: IETypeAMBR, Instance: 0, Value: val}
}

// EncodeEBI encodes the EPS Bearer ID IE.
func EncodeEBI(ebi uint8, instance uint8) IE {
	return IE{Type: IETypeEBI, Instance: instance, Value: []byte{ebi & 0x0F}}
}

// DecodeEBI extracts the EBI value from an EBI IE.
func DecodeEBI(ie *IE) (uint8, error) {
	if ie == nil || len(ie.Value) < 1 {
		return 0, fmt.Errorf("gtpv2: nil or empty EBI IE")
	}
	return ie.Value[0] & 0x0F, nil
}

// EncodeBearerQoS encodes the Bearer QoS IE (TS 29.274 §8.15).
// pci=0 (may be pre-empted), pl=8 (priority), pvi=1 (pre-emptable), qci=9.
// MBR and GBR are all zero (non-GBR bearer).
//
// pci and pvi are true when pre-emption capability/vulnerability is enabled.
// On the wire a set PCI/PVI bit means "disabled" (TS 29.274 §8.15, values of
// the TS 29.212 Pre-emption-Capability/-Vulnerability AVPs: 0 = enabled).
func EncodeBearerQoS(qci, pl uint8, pci, pvi bool) IE {
	val := make([]byte, 22)
	// byte 0: PCI[6], PL[5:2], PVI[0]
	var b0 uint8
	if !pci {
		b0 |= 0x40
	}
	b0 |= (pl & 0x0F) << 2
	if !pvi {
		b0 |= 0x01
	}
	val[0] = b0
	val[1] = qci
	// bytes 2-9: MBR UL/DL = 0
	// bytes 10-21: GBR UL/DL = 0
	return IE{Type: IETypeBearerQoS, Instance: 0, Value: val}
}

// FTEID holds a decoded F-TEID.
type FTEID struct {
	InterfaceType uint8
	TEID          uint32
	IP            net.IP // IPv4 only in this implementation
}

// EncodeFTEID encodes an F-TEID IE (TS 29.274 §8.22). IPv4 only.
// flags byte = 0x80 | (ifaceType & 0x3F)
func EncodeFTEID(ifaceType uint8, teid uint32, ip net.IP, instance uint8) IE {
	v4 := ip.To4()
	if v4 == nil {
		v4 = net.IP{0, 0, 0, 0}
	}
	val := make([]byte, 9)
	val[0] = 0x80 | (ifaceType & 0x3F) // V4=1, V6=0
	binary.BigEndian.PutUint32(val[1:5], teid)
	copy(val[5:9], v4)
	return IE{Type: IETypeFTEID, Instance: instance, Value: val}
}

// DecodeFTEID parses an F-TEID IE.
func DecodeFTEID(ie *IE) (*FTEID, error) {
	if ie == nil || len(ie.Value) < 5 {
		return nil, fmt.Errorf("gtpv2: nil or short FTEID IE")
	}
	flags := ie.Value[0]
	ifaceType := flags & 0x3F
	v4bit := (flags & 0x80) != 0
	v6bit := (flags & 0x40) != 0
	teid := binary.BigEndian.Uint32(ie.Value[1:5])
	if v6bit {
		return nil, fmt.Errorf("gtpv2: IPv6 FTEID not supported")
	}
	if !v4bit {
		return nil, fmt.Errorf("gtpv2: FTEID missing address flags")
	}
	if len(ie.Value) != 9 {
		return nil, fmt.Errorf("gtpv2: FTEID IPv4 length got %d, want 9", len(ie.Value))
	}
	var ip net.IP
	ip = make(net.IP, 4)
	copy(ip, ie.Value[5:9])
	return &FTEID{InterfaceType: ifaceType, TEID: teid, IP: ip}, nil
}

// EncodeSelectionMode encodes the Selection Mode IE.
func EncodeSelectionMode(mode uint8) IE {
	return IE{Type: IETypeSelectionMode, Instance: 0, Value: []byte{mode & 0x03}}
}

// EncodeARP encodes the Allocation/Retention Priority IE value.
func EncodeARP(arp uint8) IE {
	return IE{Type: IETypeARP, Instance: 0, Value: []byte{arp}}
}

func DecodeARP(ie *IE) (uint8, error) {
	if ie == nil || len(ie.Value) < 1 {
		return 0, fmt.Errorf("gtpv2: nil or empty ARP IE")
	}
	return ie.Value[0], nil
}

func EncodeDelayValue(v uint8) IE {
	return IE{Type: IETypeDelayValue, Instance: 0, Value: []byte{v}}
}

func DecodeDelayValue(ie *IE) (uint8, error) {
	if ie == nil || len(ie.Value) < 1 {
		return 0, fmt.Errorf("gtpv2: nil or empty Delay Value IE")
	}
	return ie.Value[0], nil
}

func EncodePagingServiceInfo(v []byte) IE {
	out := make([]byte, len(v))
	copy(out, v)
	return IE{Type: IETypePagingSvcInfo, Instance: 0, Value: out}
}

// EncodeNodeType encodes the Node Type IE (TS 29.274 §8.65).
func EncodeNodeType(nodeType uint8) IE {
	return IE{Type: IETypeNodeType, Instance: 0, Value: []byte{nodeType}}
}

// EncodeCause encodes a Cause IE.
func EncodeCause(cause uint8) IE {
	// Short form: cause[0], flags[1]=0. Offending IE fields are omitted unless needed.
	return IE{Type: IETypeCause, Instance: 0, Value: []byte{cause, 0}}
}

// RAN/NAS Cause protocol types (TS 29.274 Table 8.103-0).
const (
	RANNASProtocolS1AP uint8 = 1
	RANNASProtocolEMM  uint8 = 2
	RANNASProtocolESM  uint8 = 3
)

// RANNASCause is the RAN/NAS Cause IE (TS 29.274 §8.103): the S1AP cause
// (Type = S1AP cause group) or the NAS EMM/ESM cause (Type ignored) behind a
// bearer failure.
type RANNASCause struct {
	Protocol uint8
	Type     uint8
	Value    uint8
}

// EncodeRANNASCause encodes a one-octet-value RAN/NAS Cause IE.
func EncodeRANNASCause(c RANNASCause) IE {
	return IE{Type: IETypeRANNASCause, Instance: 0, Value: []byte{c.Protocol<<4 | c.Type&0x0f, c.Value}}
}

// EncodeRecovery encodes the Recovery IE restart counter.
func EncodeRecovery(restartCounter uint8) IE {
	return IE{Type: IETypeRecovery, Instance: 0, Value: []byte{restartCounter}}
}

// DecodeCause extracts the cause value from a Cause IE.
func DecodeCause(ie *IE) (uint8, error) {
	if ie == nil || len(ie.Value) < 1 {
		return 0, fmt.Errorf("gtpv2: nil or empty Cause IE")
	}
	return ie.Value[0], nil
}

type CauseDetails struct {
	Cause               uint8
	Flags               uint8
	OffendingIEType     uint8
	OffendingIEInstance uint8
}

func DecodeCauseDetails(ie *IE) (*CauseDetails, error) {
	if ie == nil || len(ie.Value) < 1 {
		return nil, fmt.Errorf("gtpv2: nil or empty Cause IE")
	}
	d := &CauseDetails{Cause: ie.Value[0]}
	if len(ie.Value) > 1 {
		d.Flags = ie.Value[1]
	}
	if len(ie.Value) > 2 {
		d.OffendingIEType = ie.Value[2]
	}
	if len(ie.Value) > 3 {
		d.OffendingIEInstance = ie.Value[3] & 0x0F
	}
	return d, nil
}

// EncodeULI encodes a User Location Information IE with TAI + ECGI (TS 29.274 §8.21).
// plmn is the 3-byte PLMN BCD; tac is the 2-byte TAC; eci is the 28-bit E-UTRAN Cell Identity.
func EncodeULI(plmn [3]byte, tac uint16, eci uint32) IE {
	// flags: TAI(bit4=0x08) + ECGI(bit5=0x10)
	val := make([]byte, 1+5+7)
	val[0] = ULIFlagTAI | ULIFlagECGI
	// TAI: PLMN(3) + TAC(2)
	copy(val[1:4], plmn[:])
	val[4] = byte(tac >> 8)
	val[5] = byte(tac)
	// ECGI: PLMN(3) + spare(4bits)+ECI(28bits in 4 bytes)
	copy(val[6:9], plmn[:])
	val[9] = byte(eci >> 24 & 0x0F) // spare=0, top 4 bits of ECI
	val[10] = byte(eci >> 16)
	val[11] = byte(eci >> 8)
	val[12] = byte(eci)
	return IE{Type: IETypeULI, Instance: 0, Value: val}
}

// EncodeULITimestamp encodes the ULI Timestamp IE (TS 29.274 §8.141).
// The value is a 32-bit NTP timestamp in whole seconds.
func EncodeULITimestamp(ts uint32) IE {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, ts)
	return IE{Type: IETypeULITimestamp, Instance: 0, Value: val}
}

// EncodeGrouped wraps a list of IEs into a grouped IE value (for Bearer Context).
func EncodeGrouped(ieType uint8, instance uint8, grouped []IE) IE {
	return IE{Type: ieType, Instance: instance, Value: EncodeIEs(grouped)}
}

// --- S10 inter-MME context transfer types and helpers ---

// MMContextParams holds the EPS security context transferred over S10.
type MMContextParams struct {
	IntAlg     uint8
	EncAlg     uint8
	NCC        uint8
	ULNASCount uint32
	DLNASCount uint32
	KASME      []byte // 32 bytes
	NH         []byte // 32 bytes; nil/empty decoded as zeros
	MSISDN     string
	APN        string
}

// PDNParams holds the default bearer state transferred over S10.
type PDNParams struct {
	EBI        uint8
	SGWC_FTEID FTEID // S11 SGW C-plane
	SGWU_FTEID FTEID // S1-U SGW U-plane
	ENBU_FTEID FTEID // S1-U eNB U-plane
	UEIPv4     net.IP
	APN        string
}

// EncodeMMContext encodes an MM Context IE (type 107) using VectorCore's LTE-only blob:
//
//	[0]=0x01 marker, [1]=IntAlg, [2]=EncAlg, [3]=NCC,
//	[4:8]=ULCount BE, [8:12]=DLCount BE, [12:44]=KASME, [44:76]=NH,
//	[76]=len(MSISDN), [77..]=MSISDN, then APN DNS-label encoded.
func EncodeMMContext(p MMContextParams) IE {
	kasme := make([]byte, 32)
	copy(kasme, p.KASME)
	nh := make([]byte, 32)
	copy(nh, p.NH)

	msisdn := []byte(p.MSISDN)
	apnEnc := encodeDNSLabels(p.APN)

	val := make([]byte, 77+len(msisdn)+len(apnEnc))
	val[0] = 0x01
	val[1] = p.IntAlg
	val[2] = p.EncAlg
	val[3] = p.NCC
	binary.BigEndian.PutUint32(val[4:8], p.ULNASCount)
	binary.BigEndian.PutUint32(val[8:12], p.DLNASCount)
	copy(val[12:44], kasme)
	copy(val[44:76], nh)
	val[76] = uint8(len(msisdn))
	copy(val[77:], msisdn)
	copy(val[77+len(msisdn):], apnEnc)
	return IE{Type: IETypeMMContext, Instance: 0, Value: val}
}

// DecodeMMContext decodes an MM Context IE (type 107).
func DecodeMMContext(ie *IE) (*MMContextParams, error) {
	if ie == nil {
		return nil, fmt.Errorf("gtpv2: nil MMContext IE")
	}
	v := ie.Value
	if len(v) < 77 {
		return nil, fmt.Errorf("gtpv2: MMContext IE too short (%d bytes)", len(v))
	}
	if v[0] != 0x01 {
		return nil, fmt.Errorf("gtpv2: MMContext unknown marker 0x%02x", v[0])
	}
	p := &MMContextParams{
		IntAlg:     v[1],
		EncAlg:     v[2],
		NCC:        v[3],
		ULNASCount: binary.BigEndian.Uint32(v[4:8]),
		DLNASCount: binary.BigEndian.Uint32(v[8:12]),
		KASME:      make([]byte, 32),
		NH:         make([]byte, 32),
	}
	copy(p.KASME, v[12:44])
	copy(p.NH, v[44:76])
	msisdnLen := int(v[76])
	off := 77
	if off+msisdnLen > len(v) {
		return nil, fmt.Errorf("gtpv2: MMContext MSISDN overflow (%d+%d > %d)", off, msisdnLen, len(v))
	}
	if msisdnLen > 0 {
		p.MSISDN = string(v[off : off+msisdnLen])
	}
	off += msisdnLen
	if off < len(v) {
		p.APN = decodeDNSLabels(v[off:])
	}
	return p, nil
}

// EncodePDNConnection encodes a PDN Connection grouped IE (type 109) containing
// EBI, SGW C-plane F-TEID, SGW U-plane F-TEID, eNB U-plane F-TEID, PAA, APN.
func EncodePDNConnection(p PDNParams) IE {
	children := []IE{
		EncodeEBI(p.EBI, 0),
		EncodeFTEID(IFTypeS11S4SGW, p.SGWC_FTEID.TEID, p.SGWC_FTEID.IP, 0),
		EncodeFTEID(IFTypeS1USGW, p.SGWU_FTEID.TEID, p.SGWU_FTEID.IP, 1),
		EncodeFTEID(IFTypeS1UENB, p.ENBU_FTEID.TEID, p.ENBU_FTEID.IP, 2),
		EncodePAA(p.UEIPv4),
		EncodeAPN(p.APN),
	}
	return EncodeGrouped(IETypePDNConnection, 0, children)
}

// DecodePDNConnection decodes a PDN Connection grouped IE (type 109).
func DecodePDNConnection(ie *IE) (*PDNParams, error) {
	if ie == nil {
		return nil, fmt.Errorf("gtpv2: nil PDNConnection IE")
	}
	children, err := FindGroupedIEs(ie)
	if err != nil {
		return nil, fmt.Errorf("gtpv2: decode PDNConnection grouped: %w", err)
	}
	p := &PDNParams{}
	if ebiIE := FindIE(children, IETypeEBI, 0); ebiIE != nil {
		p.EBI, _ = DecodeEBI(ebiIE)
	}
	if fteid := FindIE(children, IETypeFTEID, 0); fteid != nil {
		if f, e := DecodeFTEID(fteid); e == nil {
			p.SGWC_FTEID = *f
		}
	}
	if fteid := FindIE(children, IETypeFTEID, 1); fteid != nil {
		if f, e := DecodeFTEID(fteid); e == nil {
			p.SGWU_FTEID = *f
		}
	}
	if fteid := FindIE(children, IETypeFTEID, 2); fteid != nil {
		if f, e := DecodeFTEID(fteid); e == nil {
			p.ENBU_FTEID = *f
		}
	}
	if paaIE := FindIE(children, IETypePAA, 0); paaIE != nil {
		if ip, e := DecodePAA(paaIE); e == nil {
			p.UEIPv4 = ip
		}
	}
	if apnIE := FindIE(children, IETypeAPN, 0); apnIE != nil {
		p.APN = decodeDNSLabels(apnIE.Value)
	}
	return p, nil
}

// EncodeCompleteRequestMsg encodes a Complete Request Message IE (type 116).
// The value is the raw NAS PDU bytes (e.g., a TAU Request).
func EncodeCompleteRequestMsg(data []byte) IE {
	v := make([]byte, len(data))
	copy(v, data)
	return IE{Type: IETypeCompleteRequestMsg, Instance: 0, Value: v}
}

// DecodeIMSI decodes an IMSI IE value from BCD encoding.
func DecodeIMSI(ie *IE) (string, error) {
	if ie == nil || len(ie.Value) == 0 {
		return "", fmt.Errorf("gtpv2: nil or empty IMSI IE")
	}
	return bcdDecode(ie.Value), nil
}

func bcdDecode(bcd []byte) string {
	var digits []byte
	for _, b := range bcd {
		lo := b & 0x0F
		hi := (b >> 4) & 0x0F
		digits = append(digits, '0'+lo)
		if hi != 0x0F {
			digits = append(digits, '0'+hi)
		}
	}
	return string(digits)
}

func decodeDNSLabels(b []byte) string {
	var parts []string
	for i := 0; i < len(b); {
		n := int(b[i])
		i++
		if n == 0 {
			break
		}
		if i+n > len(b) {
			break
		}
		parts = append(parts, string(b[i:i+n]))
		i += n
	}
	return strings.Join(parts, ".")
}

// --- helpers ---

func bcdEncode(digits string) []byte {
	n := len(digits)
	out := make([]byte, (n+1)/2)
	for i, ch := range digits {
		nibble := byte(ch - '0')
		if i%2 == 0 {
			out[i/2] = nibble
		} else {
			out[i/2] |= nibble << 4
		}
	}
	if n%2 != 0 {
		out[n/2] |= 0xF0 // filler nibble
	}
	return out
}

// encodeDNSLabels converts "internet.mnc095.mcc204.gprs" → DNS label encoding.
func encodeDNSLabels(apn string) []byte {
	if len(apn) == 0 {
		return []byte{0}
	}
	var out []byte
	start := 0
	for i := 0; i <= len(apn); i++ {
		if i == len(apn) || apn[i] == '.' {
			label := apn[start:i]
			out = append(out, byte(len(label)))
			out = append(out, []byte(label)...)
			start = i + 1
		}
	}
	return out
}
