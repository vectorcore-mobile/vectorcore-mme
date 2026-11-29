package s1ap

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/roaming"
	"github.com/vectorcore/mme/internal/uecontext"
)

const afAddr = "10.10.60.1:36412"

type resyncS6aMock struct {
	NoopS6aClient
	mu      sync.Mutex
	resyncs [][]byte
	err     error
}

func (m *resyncS6aMock) SendResynchronizationAIR(_ string, _ [3]byte, _ uint32, resync []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resyncs = append(m.resyncs, append([]byte(nil), resync...))
	return m.err
}

func (m *resyncS6aMock) SendResynchronizationAIRToHSS(_ roaming.S6aRequest, _ uint32, resync []byte) error {
	return m.SendResynchronizationAIR("", [3]byte{}, 0, resync)
}

func (m *resyncS6aMock) calls() [][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([][]byte(nil), m.resyncs...)
}

func afVector(seed byte) (rand, xres, autn, kasme []byte) {
	fill := func(n int, b byte) []byte { return bytes.Repeat([]byte{b}, n) }
	return fill(16, seed), fill(8, seed+1), fill(16, seed+2), fill(32, seed+3)
}

func afAUTS() []byte { return bytes.Repeat([]byte{0x5A}, emm.AUTSLength) }

// newAuthFailureFixture returns an attaching UE that has been sent an
// Authentication Request for the vector afVector(0x10).
func newAuthFailureFixture(t *testing.T) (*Server, *resyncS6aMock, *uecontext.Context, chan []byte) {
	t.Helper()
	return newAuthFailureFixtureWith(t, 0)
}

// newAuthFailureFixtureWith uses the given T3460 duration (0 = default).
func newAuthFailureFixtureWith(t *testing.T, t3460 time.Duration) (*Server, *resyncS6aMock, *uecontext.Context, chan []byte) {
	t.Helper()
	srv := newTAUTestServer()
	srv.t3460 = t3460
	mock := &resyncS6aMock{}
	srv.s6a = mock
	ch := setupSendCapture(srv, afAddr)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "001010000000555"
	ue.ENBGlobalID = afAddr
	ue.ENBS1APID = 77
	ue.AttachStep = uecontext.AttachStepWaitingAIA
	ue.Unlock()
	srv.ueManager.Register(ue)
	t.Cleanup(func() { srv.ueManager.Remove(ue) })

	rand, xres, autn, kasme := afVector(0x10)
	srv.HandleAIAResult(ue.MMEUES1APID, rand, xres, autn, kasme, nil)
	if got := nextNASType(t, ch); got != emm.MsgAuthenticationRequest {
		t.Fatalf("first downlink NAS type = %#x, want Authentication Request", got)
	}
	return srv, mock, ue, ch
}

// nextNASType returns the EMM message type of the next Downlink NAS Transport.
func nextNASType(t *testing.T, ch chan []byte) uint8 {
	t.Helper()
	select {
	case raw := <-ch:
		nasPDU := decodeDownlinkNASFromRawPDU(t, raw)
		if len(nasPDU) < 2 {
			t.Fatalf("short NAS PDU %x", nasPDU)
		}
		plain := nasPDU
		if nasPDU[0]&0x0F == emm.PDEPSMobilityMgmt && nasPDU[0]>>4 != 0 {
			plain = nasPDU[6:] // security protected: 6-octet header, then the plain message
		}
		if len(plain) >= 3 && plain[0]&0x0F == 0x02 { // ESM: EBI|PD, PTI, message type
			return plain[2]
		}
		if len(plain) < 2 {
			t.Fatalf("short NAS PDU %x", nasPDU)
		}
		return plain[1]
	case <-time.After(300 * time.Millisecond):
		t.Fatal("no downlink NAS")
	}
	return 0
}

func expectNoNAS(t *testing.T, ch chan []byte) {
	t.Helper()
	select {
	case raw := <-ch:
		t.Fatalf("unexpected downlink NAS %x", decodeDownlinkNASFromRawPDU(t, raw))
	case <-time.After(60 * time.Millisecond):
	}
}

func ueRemoved(srv *Server, ue *uecontext.Context) bool {
	_, ok := srv.ueManager.GetByMMEID(ue.MMEUES1APID)
	return !ok
}

func TestAuthFailure_SynchFailureResyncsThenNewChallenge(t *testing.T) {
	srv, mock, ue, ch := newAuthFailureFixture(t)
	rand, _, _, _ := afVector(0x10)
	ue.Lock()
	ksiBefore := ue.NASKSI
	ue.Unlock()

	if err := srv.processNAS(ue, emm.EncodeAuthenticationFailure(emm.CauseSynchFailure, afAUTS())); err != nil {
		t.Fatalf("processNAS: %v", err)
	}
	calls := mock.calls()
	if len(calls) != 1 {
		t.Fatalf("re-synchronisation AIRs = %d, want 1", len(calls))
	}
	if want := append(append([]byte(nil), rand...), afAUTS()...); !bytes.Equal(calls[0], want) {
		t.Fatalf("Re-Synchronization-Info = %x, want RAND||AUTS %x", calls[0], want)
	}
	expectNoNAS(t, ch)
	ue.Lock()
	if ue.AttachStep != uecontext.AttachStepWaitingAIA || ue.XRES != nil || ue.RAND != nil {
		t.Fatalf("after resync request: step=%d xres=%x rand=%x", ue.AttachStep, ue.XRES, ue.RAND)
	}
	ue.Unlock()

	// The HSS answers with fresh vectors: a new Authentication Request.
	rand2, xres2, autn2, kasme2 := afVector(0x40)
	srv.HandleAIAResult(ue.MMEUES1APID, rand2, xres2, autn2, kasme2, nil)
	if got := nextNASType(t, ch); got != emm.MsgAuthenticationRequest {
		t.Fatalf("NAS after resync AIA = %#x, want Authentication Request", got)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.NASKSI == ksiBefore {
		t.Fatalf("NAS KSI not advanced for the new challenge (%d)", ue.NASKSI)
	}
	if ue.AttachStep != uecontext.AttachStepWaitingAuthResp {
		t.Fatalf("attach step = %d, want waiting Authentication Response", ue.AttachStep)
	}
}

func TestAuthFailure_SecondSynchFailureRejects(t *testing.T) {
	srv, mock, ue, ch := newAuthFailureFixture(t)
	_ = srv.processNAS(ue, emm.EncodeAuthenticationFailure(emm.CauseSynchFailure, afAUTS()))
	rand2, xres2, autn2, kasme2 := afVector(0x40)
	srv.HandleAIAResult(ue.MMEUES1APID, rand2, xres2, autn2, kasme2, nil)
	nextNASType(t, ch)

	_ = srv.processNAS(ue, emm.EncodeAuthenticationFailure(emm.CauseSynchFailure, afAUTS()))
	if got := nextNASType(t, ch); got != emm.MsgAuthenticationReject {
		t.Fatalf("NAS after second synch failure = %#x, want Authentication Reject", got)
	}
	if n := len(mock.calls()); n != 1 {
		t.Fatalf("re-synchronisation AIRs = %d, want 1", n)
	}
	if !ueRemoved(srv, ue) {
		t.Fatal("UE context kept after Authentication Reject")
	}
}

func TestAuthFailure_TerminalCausesSendAuthenticationReject(t *testing.T) {
	for _, tc := range []struct {
		name string
		pdu  []byte
	}{
		{"MAC failure #20", emm.EncodeAuthenticationFailure(emm.CauseMACFailure, nil)},
		{"non-EPS auth unacceptable #26", emm.EncodeAuthenticationFailure(emm.CauseNonEPSAuthenticationUnacceptable, nil)},
		{"synch failure without AUTS", emm.EncodeAuthenticationFailure(emm.CauseSynchFailure, nil)},
		{"synch failure with short AUTS", emm.EncodeAuthenticationFailure(emm.CauseSynchFailure, afAUTS()[:13])},
		{"unknown cause", emm.EncodeAuthenticationFailure(0x6F, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, mock, ue, ch := newAuthFailureFixture(t)
			if err := srv.processNAS(ue, tc.pdu); err != nil {
				t.Fatalf("processNAS: %v", err)
			}
			if got := nextNASType(t, ch); got != emm.MsgAuthenticationReject {
				t.Fatalf("NAS = %#x, want Authentication Reject (0x54), not Attach Reject", got)
			}
			if n := len(mock.calls()); n != 0 {
				t.Fatalf("re-synchronisation AIRs = %d, want 0", n)
			}
			if !ueRemoved(srv, ue) {
				t.Fatal("UE context kept after Authentication Reject")
			}
		})
	}
}

func TestAuthFailure_ResyncAIRSendErrorRejects(t *testing.T) {
	srv, mock, ue, ch := newAuthFailureFixture(t)
	mock.err = errors.New("no HSS peer")
	_ = srv.processNAS(ue, emm.EncodeAuthenticationFailure(emm.CauseSynchFailure, afAUTS()))
	if got := nextNASType(t, ch); got != emm.MsgAuthenticationReject {
		t.Fatalf("NAS = %#x, want Authentication Reject", got)
	}
	if !ueRemoved(srv, ue) {
		t.Fatal("UE context kept after Authentication Reject")
	}
}

func TestAuthFailure_IgnoredWithoutOutstandingChallenge(t *testing.T) {
	srv, mock, ue, ch := newAuthFailureFixture(t)
	ue.Lock()
	ue.AttachStep = uecontext.AttachStepWaitingAIA
	ue.Unlock()
	_ = srv.processNAS(ue, emm.EncodeAuthenticationFailure(emm.CauseSynchFailure, afAUTS()))
	expectNoNAS(t, ch)
	if n := len(mock.calls()); n != 0 || ueRemoved(srv, ue) {
		t.Fatalf("stray Authentication Failure acted on: resyncs=%d removed=%v", n, ueRemoved(srv, ue))
	}
}

func TestAuthResponse_RESMismatchSendsAuthenticationReject(t *testing.T) {
	srv, _, ue, ch := newAuthFailureFixture(t)
	resp := []byte{emm.PDEPSMobilityMgmt, emm.MsgAuthenticationResponse, 8, 9, 9, 9, 9, 9, 9, 9, 9}
	if err := srv.processNAS(ue, resp); err != nil {
		t.Fatalf("processNAS: %v", err)
	}
	if got := nextNASType(t, ch); got != emm.MsgAuthenticationReject {
		t.Fatalf("NAS = %#x, want Authentication Reject", got)
	}
	if !ueRemoved(srv, ue) {
		t.Fatal("UE context kept after Authentication Reject")
	}
}

func TestAuthResponse_LateResponseAfterSynchFailureDoesNotAuthenticate(t *testing.T) {
	srv, _, ue, ch := newAuthFailureFixture(t)
	_, xres, _, _ := afVector(0x10)
	_ = srv.processNAS(ue, emm.EncodeAuthenticationFailure(emm.CauseSynchFailure, afAUTS()))

	for _, res := range [][]byte{xres, {}} { // the old RES, and an empty one
		resp := append([]byte{emm.PDEPSMobilityMgmt, emm.MsgAuthenticationResponse, byte(len(res))}, res...)
		_ = srv.processNAS(ue, resp)
		expectNoNAS(t, ch) // no Security Mode Command
		ue.Lock()
		step := ue.AttachStep
		ue.Unlock()
		if step != uecontext.AttachStepWaitingAIA {
			t.Fatalf("late Authentication Response (RES %x) moved attach step to %d", res, step)
		}
	}
}

func TestAuthResponse_SuccessResetsResyncCounter(t *testing.T) {
	srv, _, ue, ch := newAuthFailureFixture(t)
	_ = srv.processNAS(ue, emm.EncodeAuthenticationFailure(emm.CauseSynchFailure, afAUTS()))
	rand2, xres2, autn2, kasme2 := afVector(0x40)
	srv.HandleAIAResult(ue.MMEUES1APID, rand2, xres2, autn2, kasme2, nil)
	nextNASType(t, ch)

	resp := append([]byte{emm.PDEPSMobilityMgmt, emm.MsgAuthenticationResponse, byte(len(xres2))}, xres2...)
	if err := srv.processNAS(ue, resp); err != nil {
		t.Fatalf("processNAS: %v", err)
	}
	if got := nextNASType(t, ch); got != emm.MsgSecurityModeCommand {
		t.Fatalf("NAS after valid RES = %#x, want Security Mode Command", got)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.AuthResyncAttempts != 0 {
		t.Fatalf("AuthResyncAttempts = %d, want 0 after successful authentication", ue.AuthResyncAttempts)
	}
}
