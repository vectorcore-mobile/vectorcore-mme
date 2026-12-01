package gtpv2

import (
	"bytes"
	"net"
	"testing"
)

// TS 29.274 §8.14: PAA value = PDN type, then IPv4 (4), IPv6 prefix length
// + IPv6 (1+16), or both with IPv6 first (1+16+4).
func TestEncodePAARequestPerPDNType(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pdnType uint8
		want    []byte
	}{
		{"IPv4", PDNTypeIPv4, []byte{1, 0, 0, 0, 0}},
		{"IPv6", PDNTypeIPv6, append([]byte{2, 64}, make([]byte, 16)...)},
		{"IPv4v6", PDNTypeIPv4v6, append([]byte{3, 64}, make([]byte, 20)...)},
		{"unset falls back to IPv4", 0, []byte{1, 0, 0, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ie := EncodePAARequest(tc.pdnType)
			if ie.Type != IETypePAA || !bytes.Equal(ie.Value, tc.want) {
				t.Fatalf("PAA got type %d value % x, want % x", ie.Type, ie.Value, tc.want)
			}
		})
	}
}

// TS 29.274 Table 7.2.1-1: the CSR PAA PDN type matches the PDN Type IE, and
// DAF is set for IPv4v6 (in the same Indication IE as HI).
func TestCreateSessionRequestPAAAndDualAddressBearerFlag(t *testing.T) {
	for _, tc := range []struct {
		name       string
		pdnType    uint8
		hi         bool
		wantPAALen int
		wantInd    []byte // nil: no Indication IE
	}{
		{"IPv4", PDNTypeIPv4, false, 5, nil},
		{"IPv6", PDNTypeIPv6, false, 18, nil},
		{"IPv4v6 sets DAF", PDNTypeIPv4v6, false, 22, []byte{0x80, 0, 0, 0, 0, 0, 0, 0}},
		{"IPv4v6 handover: DAF and HI in one IE", PDNTypeIPv4v6, true, 22, []byte{0xA0, 0, 0, 0, 0, 0, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			csr := handoverCSR(tc.hi)
			csr.PDNType = tc.pdnType
			ies := rawTopLevelIEs(t, csr.Encode(7))
			pdnTypes, paas := ies[IETypePDNType], ies[IETypePAA]
			if len(pdnTypes) != 1 || len(paas) != 1 {
				t.Fatalf("PDN Type IEs %d, PAA IEs %d, want 1 each", len(pdnTypes), len(paas))
			}
			if paas[0][0] != pdnTypes[0][0] || paas[0][0] != tc.pdnType {
				t.Fatalf("PAA PDN type %d, PDN Type IE %d, want %d", paas[0][0], pdnTypes[0][0], tc.pdnType)
			}
			if len(paas[0]) != tc.wantPAALen {
				t.Fatalf("PAA length %d, want %d", len(paas[0]), tc.wantPAALen)
			}
			inds := ies[IETypeIndication]
			if tc.wantInd == nil {
				if len(inds) != 0 {
					t.Fatalf("Indication IE % x, want none", inds[0])
				}
				return
			}
			if len(inds) != 1 || !bytes.Equal(inds[0], tc.wantInd) {
				t.Fatalf("Indication IEs %x, want exactly one % x", inds, tc.wantInd)
			}
		})
	}
}

func csrspWithPAA(paa IE) *Message {
	return &Message{
		Type: MsgCreateSessionResponse,
		IEs: []IE{
			{Type: IETypeCause, Value: []byte{CauseRequestAccepted, 0x00}},
			EncodeFTEID(IFTypeS11S4SGW, 0x01020304, net.ParseIP("10.0.0.2"), 0),
			paa,
			EncodeGrouped(IETypeBearerContext, 0, []IE{
				EncodeEBI(5, 0),
				EncodeFTEID(IFTypeS1USGW, 0x10203040, net.ParseIP("10.0.0.3"), 0),
			}),
		},
	}
}

func TestDecodeCreateSessionResponsePAAPerPDNType(t *testing.T) {
	v4 := net.ParseIP("100.64.0.10").To4()
	v6 := net.ParseIP("2001:db8:1:2::abcd")
	for _, tc := range []struct {
		name     string
		value    []byte
		wantType uint8
		wantV4   net.IP
		wantV6   net.IP
	}{
		{"IPv4", append([]byte{1}, v4...), PDNTypeIPv4, v4, nil},
		{"IPv6", append([]byte{2, 64}, v6...), PDNTypeIPv6, nil, v6},
		{"IPv4v6", append(append([]byte{3, 64}, v6...), v4...), PDNTypeIPv4v6, v4, v6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := DecodeCreateSessionResponse(csrspWithPAA(IE{Type: IETypePAA, Value: tc.value}))
			if err != nil {
				t.Fatalf("DecodeCreateSessionResponse: %v", err)
			}
			if resp.PDNType != tc.wantType || !resp.UEIPv4.Equal(tc.wantV4) || !resp.UEIPv6.Equal(tc.wantV6) {
				t.Fatalf("PAA got type %d v4 %v v6 %v", resp.PDNType, resp.UEIPv4, resp.UEIPv6)
			}
			if tc.wantV6 != nil && resp.UEIPv6Prefix != 64 {
				t.Fatalf("IPv6 prefix length %d, want 64", resp.UEIPv6Prefix)
			}
		})
	}
}

func TestDecodePAAIPv4FromIPv4v6AndTruncated(t *testing.T) {
	v4v6 := append(append([]byte{3, 64}, make([]byte, 16)...), 10, 0, 0, 1)
	if ip, err := DecodePAA(&IE{Type: IETypePAA, Value: v4v6}); err != nil || !ip.Equal(net.IPv4(10, 0, 0, 1)) {
		t.Fatalf("DecodePAA(IPv4v6) = %v, %v", ip, err)
	}
	if _, err := DecodePAA(&IE{Type: IETypePAA, Value: append([]byte{2, 64}, make([]byte, 16)...)}); err == nil {
		t.Fatal("DecodePAA(IPv6) returned an IPv4 address")
	}
	if _, err := DecodePAAAddresses(&IE{Type: IETypePAA, Value: []byte{3, 64, 1, 2}}); err == nil {
		t.Fatal("truncated IPv4v6 PAA accepted")
	}
}
