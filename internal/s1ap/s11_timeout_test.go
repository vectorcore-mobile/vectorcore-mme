package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// A Create Session Request timeout that arrives after the attach moved on
// (e.g. a late answer was already handled) must not reject a working UE.
func TestCSRTimeoutAfterAttachMovedOnIsIgnored(t *testing.T) {
	const addr = "10.10.98.1:36412"
	srv, _, ue, ch := connectedRegisteredUE(t, addr)
	ue.Lock()
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	srv.HandleCSRResult(mmeID, nil, gtpv2.ErrRequestTimeout)

	if _, _, _, ok := nextDownlink(t, ch, 100*time.Millisecond); ok {
		t.Fatal("S1AP sent for a stale Create Session Request timeout")
	}
	if st := emmState(ue); st != emm.StateRegistered {
		t.Fatalf("EMM state %s, want REGISTERED", st)
	}
}

// While the attach waits for the Create Session Response, the timeout
// rejects it as any S11 failure does.
func TestCSRTimeoutDuringAttachRejects(t *testing.T) {
	const addr = "10.10.98.2:36412"
	srv, _, ue, ch := connectedRegisteredUE(t, addr)
	ue.Lock()
	ue.AttachStep = uecontext.AttachStepWaitingCSRsp
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	srv.HandleCSRResult(mmeID, nil, gtpv2.ErrRequestTimeout)

	_, plain, _, ok := nextDownlink(t, ch, time.Second)
	if !ok || len(plain) < 2 || plain[1] != emm.MsgAttachReject {
		t.Fatalf("NAS %x ok=%v, want Attach Reject", plain, ok)
	}
}
