package s6a

import (
	"bytes"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/diameter/peer"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// The M-TMSI of a purged UE is frozen if the PUA is a success with the flag
// "freeze M-TMSI" (TS 29.272 §5.2.1.3.2). The PUA is read from its octets.
func TestPUAFreezesMTMSI(t *testing.T) {
	guti := &emm.GUTI{PLMN: [3]byte{0x13, 0x51, 0x34}, MMEGI: 1, MMEC: 1, MTMSI: 77}
	flags := func(v uint32) *uint32 { return &v }
	for _, tc := range []struct {
		name       string
		result     uint32
		flags      *uint32
		freezeTime time.Duration
		otherSID   bool
		want       bool
	}{
		{"flag set", diam.Success, flags(1), time.Hour, false, true},
		{"only the P-TMSI flag", diam.Success, flags(2), time.Hour, false, false},
		{"no flags", diam.Success, nil, time.Hour, false, false},
		{"error", diam.UnableToComply, flags(1), time.Hour, false, false},
		{"switched off", diam.Success, flags(1), 0, false, false},
		{"answer to another request", diam.Success, flags(1), time.Hour, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ues := uecontext.NewManager()
			h := NewHandlers(config.S6aConfig{SendPUROnDetach: true, MTMSIFreezeTime: tc.freezeTime}, testDiameterConfig(), ues, nil, zap.NewNop())
			req := h.buildPUR("311435000070573", "hss", "realm", uecontext.LastKnownLocation{})
			if err := h.writePUR(&peer.Peer{Connection: &discardConn{}}, req, guti); err != nil {
				t.Fatal(err)
			}
			sid := findSessionID(req)
			if tc.otherSID {
				sid = "other"
			}
			a := req.Answer(tc.result)
			a.InsertAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid)))
			if tc.flags != nil {
				a.NewAVP(1442, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Unsigned32(*tc.flags))
			}
			wire, err := a.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			pua, err := diam.ReadMessage(bytes.NewReader(wire), dict.Default)
			if err != nil {
				t.Fatal(err)
			}
			h.handlePUA(nil, pua)
			if got := ues.GUTIReserved(guti); got != tc.want {
				t.Errorf("frozen: %v, want %v", got, tc.want)
			}
			if _, left := h.takePUR(findSessionID(req)); left != tc.otherSID {
				t.Errorf("GUTI kept after the PUA: %v", left)
			}
		})
	}
}
