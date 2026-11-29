package s1ap

import (
	"bytes"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// nextDownlink returns the next S1AP message: its procedure code and, for a
// Downlink NAS Transport, the plain EMM message (security header removed).
func nextDownlink(t *testing.T, ch chan []byte, within time.Duration) (proc uint8, plain, raw []byte, ok bool) {
	t.Helper()
	proc, nasPDU, ok := nextS1AP(t, ch, within)
	if !ok {
		return 0, nil, nil, false
	}
	plain = nasPDU
	if len(nasPDU) > 6 && nasPDU[0]>>4 != 0 {
		plain = nasPDU[6:]
	}
	return proc, plain, nasPDU, true
}

// expectNetworkDetachRequest skips other messages until a Detach Request
// "re-attach required" arrives, and returns it as sent (protected).
func expectNetworkDetachRequest(t *testing.T, ch chan []byte, within time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			t.Fatal("no network Detach Request sent")
		}
		proc, plain, raw, ok := nextDownlink(t, ch, left)
		if !ok {
			t.Fatal("no network Detach Request sent")
		}
		if proc == pdu.ProcDownlinkNASTransport && len(plain) >= 3 && plain[1] == emm.MsgDetachRequest {
			if plain[2]&0x07 != emm.NetworkDetachTypeReattachRequired {
				t.Fatalf("detach type %d, want re-attach required", plain[2]&0x07)
			}
			return raw
		}
	}
}

func expectUEContextReleaseCommand(t *testing.T, ch chan []byte, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			t.Fatal("no UE Context Release Command sent")
		}
		proc, plain, _, ok := nextDownlink(t, ch, left)
		if !ok {
			t.Fatal("no UE Context Release Command sent")
		}
		if proc == pdu.ProcDownlinkNASTransport && len(plain) >= 2 && plain[1] == emm.MsgDetachRequest {
			t.Fatal("Detach Request sent again where a UE Context Release Command was expected")
		}
		if proc == pdu.ProcUEContextRelease {
			return
		}
	}
}

func connectedRegisteredUE(t *testing.T, addr string) (*Server, *v2S11, *uecontext.Context, chan []byte) {
	t.Helper()
	srv, mock, ue, ch := newV2ResumeFixture(t, addr)
	ue.Lock()
	ue.AttachStep = uecontext.AttachStepNone
	ue.SetECMState(emm.ECMConnected)
	ue.Unlock()
	return srv, mock, ue, ch
}

// K: the S-GW lost the primary PDN session (resume Modify Bearer answered
// Context Not Found). The UE is detached with "re-attach required", every
// session is deleted, and the Detach Accept releases the S1 connection.
func TestResumeMBRContextNotFoundOnPrimaryDetachesUE(t *testing.T) {
	const addr = "10.10.97.1:36412"
	srv, mock, ue, ch := newV2ResumeFixture(t, addr)

	sendResumeICSResponse(srv, ue, addr, []uint8{5, 6, 7}, nil)
	answerMBR(srv, ue, mock.mbrFor(t, v1InternetS11), gtpv2.CauseContextNotFound)
	answerMBR(srv, ue, mock.mbrFor(t, v1IMSS11), gtpv2.CauseRequestAccepted)

	expectNetworkDetachRequest(t, ch, time.Second)
	if st := emmState(ue); st != emm.StateDeregisteredInitiated {
		t.Fatalf("EMM state %s, want DEREGISTERED-INITIATED", st)
	}
	if _, dsr, _ := mock.counts(); dsr != 2 {
		t.Fatalf("Delete Session Requests = %d, want 2 (internet and IMS)", dsr)
	}

	if err := srv.processDetachAccept(ue, zap.NewNop()); err != nil {
		t.Fatalf("processDetachAccept: %v", err)
	}
	expectUEContextReleaseCommand(t, ch, time.Second)
	ue.Lock()
	pending, mmeID := ue.NetworkDetachPending, ue.MMEUES1APID
	ue.Unlock()
	if pending {
		t.Fatal("network detach still pending after Detach Accept")
	}
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(mmeID, v2ENBUEID))
	if !ueRemoved(srv, ue) {
		t.Fatal("detached UE kept after UE Context Release Complete")
	}
}

// B: the primary PDN lost service in a handover.
func TestHandoverPrimaryLostDetachesUE(t *testing.T) {
	const addr = "10.10.97.2:36412"
	srv, mock, ue, ch := connectedRegisteredUE(t, addr)

	ue.Lock()
	plan := srv.planUnservedBearersLocked(ue, []uint8{5, 6}, "s1_ho_unserved")
	ue.Unlock()
	if !plan.primaryLost {
		t.Fatal("plan did not mark the primary PDN lost")
	}
	srv.executeUnservedBearerPlan(ue, plan, "s1_ho_unserved", zap.NewNop())

	expectNetworkDetachRequest(t, ch, time.Second)
	if _, dsr, cmd := mock.counts(); dsr != 2 || cmd != 0 {
		t.Fatalf("DSR=%d DeleteBearerCommand=%d, want 2 DSRs and no command", dsr, cmd)
	}
	if st := emmState(ue); st != emm.StateDeregisteredInitiated {
		t.Fatalf("EMM state %s, want DEREGISTERED-INITIATED", st)
	}
}

// T3422: the Detach Request is resent four times with a fresh NAS COUNT,
// then the detach completes locally with a UE Context Release Command.
func TestT3422RetransmitsFourTimesThenReleases(t *testing.T) {
	old := t3422Duration
	t3422Duration = 20 * time.Millisecond
	t.Cleanup(func() { t3422Duration = old })
	const addr = "10.10.97.3:36412"
	srv, _, ue, ch := connectedRegisteredUE(t, addr)

	if !srv.detachUEByNetwork(ue, "test", zap.NewNop()) {
		t.Fatal("detachUEByNetwork refused a registered UE")
	}
	first := expectNetworkDetachRequest(t, ch, time.Second)
	prev := first
	for i := 1; i <= t3422MaxRetransmissions; i++ {
		got := expectNetworkDetachRequest(t, ch, time.Second)
		if bytes.Equal(got, prev) {
			t.Fatalf("retransmission %d reused the previous NAS COUNT", i)
		}
		prev = got
	}
	expectUEContextReleaseCommand(t, ch, time.Second)
	if srv.detachUEByNetwork(ue, "again", zap.NewNop()) {
		t.Fatal("a second network detach was started for a detaching UE")
	}
}

// A UE Detach Request crossing the network's: T3422 stops and the UE gets
// Detach Accept.
func TestUEDetachCrossesNetworkDetach(t *testing.T) {
	old := t3422Duration
	t3422Duration = 30 * time.Millisecond
	t.Cleanup(func() { t3422Duration = old })
	const addr = "10.10.97.4:36412"
	srv, _, ue, ch := connectedRegisteredUE(t, addr)

	srv.detachUEByNetwork(ue, "test", zap.NewNop())
	expectNetworkDetachRequest(t, ch, time.Second)

	if err := srv.processDetach(ue, []byte{emm.DetachTypeNormal}, zap.NewNop()); err != nil {
		t.Fatalf("processDetach: %v", err)
	}
	sawAccept := false
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		proc, plain, _, ok := nextDownlink(t, ch, time.Until(deadline))
		if !ok {
			break
		}
		if proc == pdu.ProcDownlinkNASTransport && len(plain) >= 2 {
			switch plain[1] {
			case emm.MsgDetachAccept:
				sawAccept = true
			case emm.MsgDetachRequest:
				t.Fatal("Detach Request retransmitted after the UE's own Detach Request")
			}
		}
	}
	if !sawAccept {
		t.Fatal("no Detach Accept sent to the UE")
	}
}
