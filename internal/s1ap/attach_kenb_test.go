package s1ap

import (
	"bytes"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
)

// TS 33.401 7.2.6.2: KeNB comes from the uplink NAS COUNT of the Security Mode
// Complete, also when the UE sent more NAS messages (here the ESM Information
// Response) before the Initial Context Setup.
func TestAttachKeNBUsesSecurityModeCompleteCount(t *testing.T) {
	for name, later := range map[string]uint32{"ICS next": 0, "one more uplink NAS": 1, "two more": 2} {
		t.Run(name, func(t *testing.T) {
			srv := newTAUTestServer()
			srv.s6a = NoopS6aClient{}
			const addr = "10.0.3.20:36412"
			ch := setupSendCapture(srv, addr)
			ue, _, _ := makeRegisteredIdleUE(srv, addr)
			kasme := bytes.Repeat([]byte{0x5a}, 32)
			ue.Lock()
			ue.ENBS1APID = 130
			ue.ECMState = emm.ECMConnected
			ue.KASME = kasme
			ue.ULNASCount = 0
			ue.Unlock()

			// Goes on to the ULR; only the key matters here.
			if err := srv.processSMCComplete(ue, nil, zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			ue.Lock()
			ue.ULNASCount = security.NASCount(later)
			ue.Unlock()
			for len(ch) > 0 {
				<-ch
			}
			if err := srv.SendInitialContextSetupWithBearers(ue.MMEUES1APID, nil, []BearerInfo{{EBI: 5, QCI: 9, ARPPriority: 8, SGWU_TEID: 1, SGWU_IP: []byte{10, 0, 0, 1}}}); err != nil {
				t.Fatal(err)
			}
			want, _ := security.DeriveKeNB(kasme, 0)
			select {
			case raw := <-ch:
				if got := decodeICSSecurityKeyBytes(t, raw); !bytes.Equal(got, want) {
					t.Errorf("KeNB %x, want %x (count 0)", got, want)
				}
			case <-time.After(time.Second):
				t.Fatal("no Initial Context Setup")
			}
		})
	}
}

func TestInitialContextSetupFailureLogsCause(t *testing.T) {
	srv := newTAUTestServer()
	log, logs := newObservedLogger()
	srv.log = log
	srv.handleInitialContextSetupFailure("10.0.3.20:36412", nil, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(99)},
		{ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupRadioNetwork, 26)},
	})
	e := logs.FilterMessage("s1ap: Initial Context Setup Failure").All()
	if len(e) != 1 || e[0].ContextMap()["cause_name"] != ies.CauseName(ies.CauseGroupRadioNetwork, 26) {
		t.Fatalf("log %+v", e)
	}
}
