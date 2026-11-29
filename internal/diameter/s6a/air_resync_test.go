package s6a

import (
	"bytes"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/roaming"
	"github.com/vectorcore/mme/internal/uecontext"
)

func resyncTestHandlers() *Handlers {
	return NewHandlers(config.S6aConfig{AIR: config.S6aAIRConfig{RequestedVectors: 1}},
		testDiameterConfig(), uecontext.NewManager(), nil, zap.NewNop())
}

func testResyncInfo() []byte {
	b := make([]byte, resynchronizationInfoLength)
	for i := range b {
		b[i] = byte(0xA0 + i)
	}
	return b
}

// resyncInfoFrom returns the Re-Synchronization-Info inside
// Requested-EUTRAN-Authentication-Info, or nil.
func resyncInfoFrom(t *testing.T, msg *diam.Message) []byte {
	t.Helper()
	grouped := findAVP(msg, avp.RequestedEUTRANAuthenticationInfo)
	if grouped == nil {
		t.Fatal("Requested-EUTRAN-Authentication-Info missing")
	}
	group, ok := grouped.Data.(*diam.GroupedAVP)
	if !ok {
		t.Fatalf("Requested-EUTRAN-Authentication-Info type %T", grouped.Data)
	}
	for _, a := range group.AVP {
		if a.Code == avp.ResynchronizationInfo {
			if a.VendorID != vendor3GPP || a.Flags&avp.Mbit == 0 || a.Flags&avp.Vbit == 0 {
				t.Fatalf("Re-Synchronization-Info vendor %d flags %#x, want 3GPP with M and V", a.VendorID, a.Flags)
			}
			return []byte(a.Data.(datatype.OctetString))
		}
	}
	return nil
}

func TestBuildAIRWithoutResyncOmitsResynchronizationInfo(t *testing.T) {
	msg := resyncTestHandlers().buildAIR("sid", "001010123456789", [3]byte{0x00, 0xf1, 0x10}, "hss", "example.net", nil)
	if got := resyncInfoFrom(t, msg); got != nil {
		t.Fatalf("ordinary AIR carries Re-Synchronization-Info %x", got)
	}
}

func TestBuildAIRWithResyncCarriesRANDAndAUTS(t *testing.T) {
	want := testResyncInfo()
	msg := resyncTestHandlers().buildAIR("sid", "001010123456789", [3]byte{0x00, 0xf1, 0x10}, "hss", "example.net", want)
	if got := resyncInfoFrom(t, msg); !bytes.Equal(got, want) {
		t.Fatalf("Re-Synchronization-Info = %x, want %x", got, want)
	}

	// Survives the wire: serialise and parse back with the default dictionary.
	raw, err := msg.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	parsed, err := diam.ReadMessage(bytes.NewReader(raw), dict.Default)
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if got := resyncInfoFrom(t, parsed); !bytes.Equal(got, want) {
		t.Fatalf("after round trip Re-Synchronization-Info = %x, want %x", got, want)
	}
}

func TestSendResynchronizationAIRRejectsWrongLength(t *testing.T) {
	h := resyncTestHandlers()
	if err := h.SendResynchronizationAIR("001010123456789", [3]byte{}, 1, make([]byte, 29)); err == nil {
		t.Fatal("expected error for 29-octet Re-Synchronization-Info")
	}
	if err := h.SendResynchronizationAIRToHSS(roaming.S6aRequest{SubscriberIMSI: "001010123456789"}, 1, make([]byte, 31)); err == nil {
		t.Fatal("expected error for 31-octet Re-Synchronization-Info")
	}
}
