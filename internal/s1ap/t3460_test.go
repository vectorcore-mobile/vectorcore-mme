package s1ap

import (
	"bytes"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

const t3460TestDuration = 40 * time.Millisecond

// newT3460Fixture is newAuthFailureFixture with a short T3460; it returns
// the first Authentication Request NAS PDU too.
func newT3460Fixture(t *testing.T) (*Server, *resyncS6aMock, *uecontext.Context, chan []byte, []byte) {
	t.Helper()
	srv, mock, ue, ch := newAuthFailureFixtureWith(t, t3460TestDuration)
	ue.Lock()
	first := append([]byte(nil), ue.PendingAuthRequestNAS...)
	ue.Unlock()
	if len(first) == 0 {
		t.Fatal("T3460 not started with the Authentication Request")
	}
	return srv, mock, ue, ch, first
}

// nextS1AP returns the next captured S1AP procedure code and, for Downlink
// NAS Transport, its NAS PDU.
func nextS1AP(t *testing.T, ch chan []byte, within time.Duration) (uint8, []byte, bool) {
	t.Helper()
	select {
	case raw := <-ch:
		msg, err := pdu.Decode(raw)
		if err != nil {
			t.Fatalf("decode S1AP: %v", err)
		}
		if msg.ProcedureCode == pdu.ProcDownlinkNASTransport {
			return msg.ProcedureCode, decodeDownlinkNASFromRawPDU(t, raw), true
		}
		return msg.ProcedureCode, nil, true
	case <-time.After(within):
		return 0, nil, false
	}
}

func TestT3460_RetransmitsFourTimesThenReleases(t *testing.T) {
	srv, _, ue, ch, first := newT3460Fixture(t)
	for i := 1; i <= t3460MaxRetransmissions; i++ {
		proc, nasPDU, ok := nextS1AP(t, ch, 10*t3460TestDuration)
		if !ok {
			t.Fatalf("retransmission %d missing", i)
		}
		if proc != pdu.ProcDownlinkNASTransport || !bytes.Equal(nasPDU, first) {
			t.Fatalf("retransmission %d: proc %d NAS %x, want identical Authentication Request %x", i, proc, nasPDU, first)
		}
	}
	proc, _, ok := nextS1AP(t, ch, 10*t3460TestDuration)
	if !ok || proc != pdu.ProcUEContextRelease {
		t.Fatalf("after 4 retransmissions: proc %d (ok=%v), want UE Context Release Command", proc, ok)
	}
	if !ueRemoved(srv, ue) {
		t.Fatal("UE context kept after T3460 abort")
	}
	if _, _, ok := nextS1AP(t, ch, 3*t3460TestDuration); ok {
		t.Fatal("message sent after T3460 abort")
	}
}

func TestT3460_ResponseAfterRetransmissionStopsTimer(t *testing.T) {
	srv, _, ue, ch, first := newT3460Fixture(t)
	if _, nasPDU, ok := nextS1AP(t, ch, 10*t3460TestDuration); !ok || !bytes.Equal(nasPDU, first) {
		t.Fatal("no retransmission")
	}
	_, xres, _, _ := afVector(0x10)
	resp := append([]byte{emm.PDEPSMobilityMgmt, emm.MsgAuthenticationResponse, byte(len(xres))}, xres...)
	if err := srv.processNAS(ue, resp); err != nil {
		t.Fatalf("processNAS: %v", err)
	}
	if got := nextNASType(t, ch); got != emm.MsgSecurityModeCommand {
		t.Fatalf("NAS after response = %#x, want Security Mode Command", got)
	}
	if _, nasPDU, ok := nextS1AP(t, ch, 4*t3460TestDuration); ok {
		t.Fatalf("Authentication Request retransmitted after the response: %x", nasPDU)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.PendingAuthRequestNAS != nil {
		t.Fatal("pending Authentication Request kept after the response")
	}
}

func TestT3460_AuthenticationFailureStopsTimer(t *testing.T) {
	srv, _, ue, ch, _ := newT3460Fixture(t)
	_ = srv.processNAS(ue, emm.EncodeAuthenticationFailure(emm.CauseSynchFailure, afAUTS()))
	if _, nasPDU, ok := nextS1AP(t, ch, 4*t3460TestDuration); ok {
		t.Fatalf("Authentication Request retransmitted while re-synchronising: %x", nasPDU)
	}
	if ueRemoved(srv, ue) {
		t.Fatal("UE removed while waiting for the re-synchronisation AIA")
	}
}

func TestT3460_NewChallengeRestartsCountAndIgnoresOldTimer(t *testing.T) {
	srv, _, ue, ch, first := newT3460Fixture(t)
	// Two retransmissions of the first challenge.
	for i := 0; i < 2; i++ {
		if _, nasPDU, ok := nextS1AP(t, ch, 10*t3460TestDuration); !ok || !bytes.Equal(nasPDU, first) {
			t.Fatalf("retransmission %d of first challenge missing", i+1)
		}
	}
	_ = srv.processNAS(ue, emm.EncodeAuthenticationFailure(emm.CauseSynchFailure, afAUTS()))
	rand2, xres2, autn2, kasme2 := afVector(0x40)
	srv.HandleAIAResult(ue.MMEUES1APID, rand2, xres2, autn2, kasme2, nil)
	_, second, ok := nextS1AP(t, ch, 10*t3460TestDuration)
	if !ok || bytes.Equal(second, first) {
		t.Fatal("no new Authentication Request for the second challenge")
	}
	// The new challenge gets its own four retransmissions.
	for i := 1; i <= t3460MaxRetransmissions; i++ {
		proc, nasPDU, ok := nextS1AP(t, ch, 10*t3460TestDuration)
		if !ok || proc != pdu.ProcDownlinkNASTransport || !bytes.Equal(nasPDU, second) {
			t.Fatalf("retransmission %d of second challenge: proc %d ok %v", i, proc, ok)
		}
	}
	if proc, _, ok := nextS1AP(t, ch, 10*t3460TestDuration); !ok || proc != pdu.ProcUEContextRelease {
		t.Fatalf("proc %d (ok=%v), want UE Context Release Command", proc, ok)
	}
}

func TestT3460_StaleTimerForOldChallengeDoesNothing(t *testing.T) {
	srv, _, ue, ch, _ := newT3460Fixture(t)
	oldRand, _, _, _ := afVector(0x10)
	ue.Lock()
	ue.RAND = bytes.Repeat([]byte{0x99}, 16) // a different challenge is now in flight
	ue.Unlock()
	srv.onT3460Expiry(ue, oldRand, srv.log)
	ue.Lock()
	ue.StopTimer(uecontext.TimerT3460)
	ue.Unlock()
	if _, nasPDU, ok := nextS1AP(t, ch, 2*t3460TestDuration); ok {
		t.Fatalf("stale T3460 retransmitted %x", nasPDU)
	}
	if ueRemoved(srv, ue) {
		t.Fatal("stale T3460 removed the UE")
	}
}

func TestT3460_RemovedUEIsNotRetransmitted(t *testing.T) {
	srv, _, ue, ch, _ := newT3460Fixture(t)
	srv.ueManager.Remove(ue) // e.g. S1 release or eNB reset (lower layer failure)
	if _, nasPDU, ok := nextS1AP(t, ch, 4*t3460TestDuration); ok {
		t.Fatalf("Authentication Request retransmitted for a removed UE: %x", nasPDU)
	}
}

func TestT3460_NoS1BindingAbortsWithoutRelease(t *testing.T) {
	srv, _, ue, ch, _ := newT3460Fixture(t)
	ue.Lock()
	ue.ENBGlobalID = ""
	ue.Unlock()
	if _, _, ok := nextS1AP(t, ch, 4*t3460TestDuration); ok {
		t.Fatal("S1AP sent for a UE without an S1 binding")
	}
	if !ueRemoved(srv, ue) {
		t.Fatal("UE without S1 binding kept after T3460 expiry")
	}
}
