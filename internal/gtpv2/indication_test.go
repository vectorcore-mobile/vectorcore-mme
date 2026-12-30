package gtpv2

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

// TS 29.274 §8.12, Figure 8.12-1: octet 5 is the first value octet.
func TestEncodeIndicationFlagBits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags IndicationFlags
		want  []byte
	}{
		{"HI", IndicationHI, []byte{0x20, 0, 0, 0, 0, 0, 0, 0}},
		{"DAF", IndicationDAF, []byte{0x80, 0, 0, 0, 0, 0, 0, 0}},
		{"OI", IndicationOI, []byte{0x08, 0, 0, 0, 0, 0, 0, 0}},
		{"CRSI", IndicationCRSI, []byte{0x00, 0x10, 0, 0, 0, 0, 0, 0}},
		{"HI+DAF in one octet", IndicationHI | IndicationDAF, []byte{0xA0, 0, 0, 0, 0, 0, 0, 0}},
		{"HI+CRSI across octets", IndicationHI | IndicationCRSI, []byte{0x20, 0x10, 0, 0, 0, 0, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ie := EncodeIndication(tc.flags)
			if ie.Type != 0x4D || ie.Instance != 0 {
				t.Fatalf("IE type/instance got %d/%d, want 77/0", ie.Type, ie.Instance)
			}
			if !bytes.Equal(ie.Value, tc.want) {
				t.Fatalf("value got % x, want % x", ie.Value, tc.want)
			}
		})
	}
}

func TestIndicationFlagsHas(t *testing.T) {
	f := IndicationHI | IndicationCRSI
	if !f.Has(IndicationHI) || !f.Has(IndicationCRSI) || !f.Has(IndicationHI|IndicationCRSI) {
		t.Fatal("Has missed a set flag")
	}
	if f.Has(IndicationDAF) || f.Has(IndicationHI|IndicationOI) {
		t.Fatal("Has reported an unset flag")
	}
}

// rawTopLevelIEs walks the message body without the package decoder, so the
// HI checks do not depend on the code under test.
func rawTopLevelIEs(t *testing.T, wire []byte) map[uint8][][]byte {
	t.Helper()
	if len(wire) < 12 || wire[0]&0x08 == 0 {
		t.Fatalf("expected a GTPv2-C header with TEID, got % x", wire)
	}
	msgLen := int(binary.BigEndian.Uint16(wire[2:4]))
	body := wire[12 : 4+msgLen]
	out := map[uint8][][]byte{}
	for len(body) > 0 {
		if len(body) < 4 {
			t.Fatalf("truncated IE header % x", body)
		}
		l := int(binary.BigEndian.Uint16(body[1:3]))
		if len(body) < 4+l {
			t.Fatalf("truncated IE type %d", body[0])
		}
		out[body[0]] = append(out[body[0]], body[4:4+l])
		body = body[4+l:]
	}
	return out
}

func handoverCSR(hi bool) *CreateSessionRequest {
	return &CreateSessionRequest{
		IMSI:               "311435300070599",
		MSISDN:             "16752012880",
		APN:                "ims",
		RATType:            RATTypeEUTRAN,
		ServingNetwork:     [3]byte{0x13, 0x51, 0x34},
		LocalS11TEID:       1,
		LocalS11IP:         net.ParseIP("10.90.250.186"),
		PGWIP:              net.ParseIP("10.90.250.92"),
		ULIPLMN:            [3]byte{0x13, 0x51, 0x34},
		ULITAC:             1,
		ULIECI:             0x00019730,
		PDNType:            PDNTypeIPv4,
		DefaultEBI:         6,
		BearerQCI:          5,
		UplinkAMBRKbps:     100000,
		DownlinkAMBRKbps:   100000,
		HandoverIndication: hi,
	}
}

// TS 29.274 Table 7.2.1-1: HI "shall be set to 1 on the S11/S4 and S5/S8
// interface during a Handover from Trusted or Untrusted Non-3GPP IP Access
// to E-UTRAN".
func TestCreateSessionRequestHandoverIndication(t *testing.T) {
	ies := rawTopLevelIEs(t, handoverCSR(true).Encode(7))
	inds := ies[0x4D]
	if len(inds) != 1 {
		t.Fatalf("Indication IEs got %d, want exactly 1", len(inds))
	}
	if inds[0][0]&0x20 == 0 {
		t.Fatalf("HI (octet 5 bit 6) not set: % x", inds[0])
	}
	if inds[0][0] != 0x20 || !bytes.Equal(inds[0][1:], make([]byte, len(inds[0])-1)) {
		t.Fatalf("unexpected extra flags: % x", inds[0])
	}
}

func TestCreateSessionRequestWithoutHandoverHasNoIndication(t *testing.T) {
	plain := handoverCSR(false).Encode(7)
	if n := len(rawTopLevelIEs(t, plain)[0x4D]); n != 0 {
		t.Fatalf("Indication IEs got %d, want none for an initial request", n)
	}
	// Adding HI inserts exactly one 12-byte IE (4 header + 8 value) and
	// changes nothing else.
	withHI := handoverCSR(true).Encode(7)
	if len(withHI) != len(plain)+12 {
		t.Fatalf("CSR length with HI got %d, want %d", len(withHI), len(plain)+12)
	}
}

func handoverMBR(hi, crsi bool) *ModifyBearerRequest {
	return &ModifyBearerRequest{
		SGWC_TEID:             0x11223344,
		EBI:                   6,
		ENBU_TEID:             0x12345678,
		ENBU_IP:               net.ParseIP("192.168.105.247").To4(),
		RATType:               RATTypeEUTRAN,
		OmitRATType:           true,
		IncludeIndicationCRSI: crsi,
		HandoverIndication:    hi,
	}
}

// TS 29.274 Table 7.2.7-1 and TS 23.401 §5.3.2.1 step 23 / §5.10.2 step 13:
// the MBR after a non-3GPP → E-UTRAN handover carries HI; with CRSI also
// set, both flags share one Indication IE.
func TestModifyBearerRequestHandoverIndication(t *testing.T) {
	for _, tc := range []struct {
		name     string
		hi, crsi bool
		want     []byte // nil: no Indication IE
	}{
		{"HI only", true, false, []byte{0x20, 0x00, 0, 0, 0, 0, 0, 0}},
		{"HI with CRSI in one IE", true, true, []byte{0x20, 0x10, 0, 0, 0, 0, 0, 0}},
		{"CRSI only unchanged", false, true, []byte{0x00, 0x10, 0, 0, 0, 0, 0, 0}},
		{"no flags no IE", false, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inds := rawTopLevelIEs(t, handoverMBR(tc.hi, tc.crsi).Encode(9))[0x4D]
			if tc.want == nil {
				if len(inds) != 0 {
					t.Fatalf("Indication IEs got %d, want none", len(inds))
				}
				return
			}
			if len(inds) != 1 {
				t.Fatalf("Indication IEs got %d, want exactly 1", len(inds))
			}
			if !bytes.Equal(inds[0], tc.want) {
				t.Fatalf("Indication got % x, want % x", inds[0], tc.want)
			}
		})
	}
}
