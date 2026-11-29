package gtpv2

import (
	"bytes"
	"testing"
)

func TestCommandSeqSetsMSBAndKeeps23Bits(t *testing.T) {
	for _, tc := range []struct{ in, want uint32 }{
		{1, 0x800001},
		{0x7FFFFF, 0xFFFFFF},
		{0x800002, 0x800002}, // allocator past 23 bits wraps into the low bits
		{0x1000003, 0x800003},
	} {
		if got := CommandSeq(tc.in); got != tc.want {
			t.Errorf("CommandSeq(%#x) = %#x, want %#x", tc.in, got, tc.want)
		}
	}
}

func TestDeleteBearerCommandEncode(t *testing.T) {
	cmd := &DeleteBearerCommand{
		SGWC_TEID: 0xAABB0006,
		Bearers: []DeleteBearerCommandBearer{
			{EBI: 7},
			{EBI: 8, RANNASCause: &RANNASCause{Protocol: RANNASProtocolS1AP, Type: 0, Value: 21}},
		},
		IncludeULI:          true,
		ULIPLMN:             [3]byte{0x00, 0xF1, 0x10},
		ULITAC:              42,
		ULIECI:              0x0123456,
		IncludeULITimestamp: true,
		ULITimestamp:        0xE5000000,
	}
	raw := cmd.Encode(CommandSeq(0x55))
	msg, err := Decode(raw)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if msg.Type != 66 {
		t.Fatalf("type = %d, want 66", msg.Type)
	}
	if msg.TEID != 0xAABB0006 {
		t.Fatalf("header TEID = %#x", msg.TEID)
	}
	if msg.SeqNum != 0x800055 {
		t.Fatalf("seq = %#x, want 0x800055", msg.SeqNum)
	}

	var ebis []uint8
	var causes [][]byte
	for _, ie := range msg.IEs {
		if ie.Type != IETypeBearerContext {
			continue
		}
		children, err := FindGroupedIEs(&ie)
		if err != nil {
			t.Fatalf("grouped: %v", err)
		}
		ebi, err := DecodeEBI(FindIE(children, IETypeEBI, 0))
		if err != nil {
			t.Fatalf("EBI: %v", err)
		}
		ebis = append(ebis, ebi)
		if c := FindIE(children, IETypeRANNASCause, 0); c != nil {
			causes = append(causes, c.Value)
		} else {
			causes = append(causes, nil)
		}
	}
	if !bytes.Equal(ebis, []byte{7, 8}) {
		t.Fatalf("bearer EBIs = %v, want [7 8]", ebis)
	}
	if causes[0] != nil || !bytes.Equal(causes[1], []byte{0x10, 21}) {
		t.Fatalf("RAN/NAS causes = %x", causes)
	}
	uli := FindIE(msg.IEs, IETypeULI, 0)
	if uli == nil || uli.Value[0] != ULIFlagTAI|ULIFlagECGI {
		t.Fatalf("ULI missing or wrong flags: %+v", uli)
	}
	if FindIE(msg.IEs, IETypeULITimestamp, 0) == nil {
		t.Fatal("ULI Timestamp missing")
	}
}

func TestDeleteBearerCommandWithoutULI(t *testing.T) {
	cmd := &DeleteBearerCommand{SGWC_TEID: 1, Bearers: []DeleteBearerCommandBearer{{EBI: 9}}, IncludeULITimestamp: true}
	msg, err := Decode(cmd.Encode(CommandSeq(1)))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if FindIE(msg.IEs, IETypeULI, 0) != nil || FindIE(msg.IEs, IETypeULITimestamp, 0) != nil {
		t.Fatal("ULI/ULI Timestamp present without IncludeULI")
	}
}

func TestDecodeDeleteBearerFailureIndication(t *testing.T) {
	raw := Encode(&Message{
		Type:   MsgDeleteBearerFailureIndication,
		TEID:   0x0F0E0D0C,
		SeqNum: 0x800010,
		IEs: []IE{
			EncodeCause(CauseContextNotFound),
			EncodeGrouped(IETypeBearerContext, 0, []IE{EncodeEBI(7, 0), EncodeCause(CauseContextNotFound)}),
			EncodeGrouped(IETypeBearerContext, 0, []IE{EncodeEBI(8, 0)}),
		},
	})
	msg, err := Decode(raw)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	fi, err := DecodeDeleteBearerFailureIndication(msg)
	if err != nil {
		t.Fatalf("DecodeDeleteBearerFailureIndication: %v", err)
	}
	if fi.Cause != CauseContextNotFound || fi.SeqNum != 0x800010 || fi.TEID != 0x0F0E0D0C {
		t.Fatalf("fi = %+v", fi)
	}
	if len(fi.Bearers) != 2 || fi.Bearers[0].EBI != 7 || fi.Bearers[1].EBI != 8 || fi.Bearers[1].Cause != CauseContextNotFound {
		t.Fatalf("bearers = %+v", fi.Bearers)
	}
}

func TestDecodeDeleteBearerFailureIndicationMissingCause(t *testing.T) {
	msg, err := Decode(Encode(&Message{Type: MsgDeleteBearerFailureIndication, SeqNum: 0x800001}))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if _, err := DecodeDeleteBearerFailureIndication(msg); err == nil {
		t.Fatal("expected error for missing Cause")
	}
}
