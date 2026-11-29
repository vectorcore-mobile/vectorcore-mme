package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/uecontext"
)

const (
	fiPeer        = "10.90.250.59:2123"
	fiLocalTEID   = uint32(0x0F0E0D0C)
	fiSGWS11TEID  = uint32(0x11112222) // attachDDNPDN's SGWC_TEID
	fiTAC         = uint16(42)
	fiEBI         = uint8(6)
	fiSeq         = uint32(0x30001)
	fiWaitTimeout = 400 * time.Millisecond
)

// newIdleDDNFixture returns an idle, pageable UE with one PDN able to take a
// DDN from fiPeer. Paging goes to the eNB at addr.
func newIdleDDNFixture(t *testing.T, addr string, cfg config.PagingConfig) (*Server, *ddnMockS11, *uecontext.Context) {
	t.Helper()
	srv := newTAUTestServer()
	srv.pagingCfg = cfg
	mock := &ddnMockS11{}
	srv.s11 = mock
	ue, _, _ := makeIdleRegisteredUE(srv, addr, fiTAC)
	registerENBWithTAC(srv, addr, fiTAC)
	attachDDNPDN(ue, fiPeer, fiLocalTEID, fiEBI)
	t.Cleanup(func() {
		ue.Lock()
		ue.StopAllTimers()
		ue.Unlock()
	})
	return srv, mock, ue
}

func sendFIDDN(srv *Server) {
	ebi := fiEBI
	srv.HandleDownlinkDataNotification(fiPeer, &gtpv2.DownlinkDataNotification{TEID: fiLocalTEID, SeqNum: fiSeq, EBI: &ebi})
}

func waitFailureIndications(t *testing.T, mock *ddnMockS11, want int, within time.Duration) []ddnFailureIndicationCall {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		got := mock.failureIndications()
		if len(got) >= want || time.Now().After(deadline) {
			// Give a late duplicate a chance to show up.
			time.Sleep(30 * time.Millisecond)
			got = mock.failureIndications()
			if len(got) != want {
				t.Fatalf("DDN Failure Indication count = %d, want %d: %+v", len(got), want, got)
			}
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func assertFI(t *testing.T, fi ddnFailureIndicationCall, peer string, teid uint32, cause uint8, imsi string) {
	t.Helper()
	if fi.peer != peer {
		t.Errorf("FI peer = %q, want %q", fi.peer, peer)
	}
	if fi.teid != teid {
		t.Errorf("FI header TEID = %#x, want %#x", fi.teid, teid)
	}
	if fi.seq != 0 {
		t.Errorf("FI seq = %d, want 0 (client allocates)", fi.seq)
	}
	if fi.cause != cause {
		t.Errorf("FI cause = %d (%s), want %d (%s)", fi.cause, gtpv2.CauseName(fi.cause), cause, gtpv2.CauseName(cause))
	}
	if fi.imsi != imsi {
		t.Errorf("FI IMSI = %q, want %q", fi.imsi, imsi)
	}
}

func TestDDNFailureIndication_PagingTimeoutSendsUENotResponding(t *testing.T) {
	srv, mock, _ := newIdleDDNFixture(t, "10.10.40.1:36412", config.PagingConfig{
		DDNEnabled: true, RetryInterval: time.Second, MaxAttempts: 1, TransactionTimeout: 80 * time.Millisecond,
	})

	sendFIDDN(srv)
	if len(mock.ackCalls) != 1 || mock.ackCalls[0].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("DDN not accepted: %+v", mock.ackCalls)
	}

	fis := waitFailureIndications(t, mock, 1, fiWaitTimeout)
	assertFI(t, fis[0], fiPeer, fiSGWS11TEID, gtpv2.CauseUEIsNotResponding, "")
}

func TestDDNFailureIndication_RetryWithNoENBSendsUnableToPage(t *testing.T) {
	const addr = "10.10.40.2:36412"
	srv, mock, ue := newIdleDDNFixture(t, addr, config.PagingConfig{
		DDNEnabled: true, RetryInterval: 30 * time.Millisecond, MaxAttempts: 3, TransactionTimeout: time.Second,
	})

	sendFIDDN(srv)
	srv.enbs.Delete(addr) // the eNB disappears before the retry

	fis := waitFailureIndications(t, mock, 1, fiWaitTimeout)
	assertFI(t, fis[0], fiPeer, fiSGWS11TEID, gtpv2.CauseUnableToPageUE, "")
	if st, _ := ddnStatus(ue); st != uecontext.DDNPagingFailed {
		t.Fatalf("DDN status = %q, want %q", st, uecontext.DDNPagingFailed)
	}
	ue.Lock()
	reason := ue.DDNPaging.FailureReason
	ue.Unlock()
	if reason != "no_matching_enb" {
		t.Fatalf("failure reason = %q, want no_matching_enb", reason)
	}
}

func TestDDNFailureIndication_NotSentWhenDDNRejectedSynchronously(t *testing.T) {
	const addr = "10.10.40.3:36412"
	srv, mock, _ := newIdleDDNFixture(t, addr, config.PagingConfig{
		DDNEnabled: true, RetryInterval: time.Second, MaxAttempts: 2, TransactionTimeout: time.Second,
	})
	srv.sends.Delete(addr) // Paging cannot be transmitted

	sendFIDDN(srv)
	if len(mock.ackCalls) != 1 || mock.ackCalls[0].cause != gtpv2.CauseUnableToPageUE {
		t.Fatalf("DDN Ack = %+v, want Unable to page UE", mock.ackCalls)
	}
	waitFailureIndications(t, mock, 0, 100*time.Millisecond)
}

func TestDDNFailureIndication_NotSentAfterServiceRequest(t *testing.T) {
	srv, mock, ue := newIdleDDNFixture(t, "10.10.40.4:36412", config.PagingConfig{
		DDNEnabled: true, RetryInterval: time.Second, MaxAttempts: 1, TransactionTimeout: 80 * time.Millisecond,
	})

	sendFIDDN(srv)
	ue.Lock()
	gen := ue.S1BindingGeneration
	ue.Unlock()
	srv.noteDDNServiceRequest(ue, 9, gen)

	waitFailureIndications(t, mock, 0, 200*time.Millisecond)
}

func TestDDNFailureIndication_PostAcceptFailureSendsUnableToPage(t *testing.T) {
	srv, mock, ue := newIdleDDNFixture(t, "10.10.40.5:36412", config.PagingConfig{
		DDNEnabled: true, RetryInterval: time.Second, MaxAttempts: 1, TransactionTimeout: time.Second,
	})

	sendFIDDN(srv)
	srv.failDDNPagingIfPending(ue, "modify_bearer_failed")

	fis := waitFailureIndications(t, mock, 1, fiWaitTimeout)
	assertFI(t, fis[0], fiPeer, fiSGWS11TEID, gtpv2.CauseUnableToPageUE, "")
}

func TestDDNFailureIndication_UnknownSessionUsesZeroTEIDAndIMSI(t *testing.T) {
	srv, mock, ue := newIdleDDNFixture(t, "10.10.40.6:36412", config.PagingConfig{
		DDNEnabled: true, RetryInterval: time.Second, MaxAttempts: 1, TransactionTimeout: 80 * time.Millisecond,
	})

	sendFIDDN(srv)
	ue.Lock()
	ue.PDNs["ims"].LocalS11TEID = 0x0BADBEEF // session replaced after the DDN
	imsi := ue.IMSI
	ue.Unlock()

	fis := waitFailureIndications(t, mock, 1, fiWaitTimeout)
	assertFI(t, fis[0], fiPeer, 0, gtpv2.CauseUEIsNotResponding, imsi)
}

func TestDDNFailureIndication_DeferredWakeTimeoutSendsUENotResponding(t *testing.T) {
	srv, mock, _, _ := newReleaseWindowFixture(t, "10.10.40.7:36412", 80*time.Millisecond)

	sendRWDDN(srv, rwSeqFirst)

	fis := waitFailureIndications(t, mock, 1, fiWaitTimeout)
	assertFI(t, fis[0], rwPeer, fiSGWS11TEID, gtpv2.CauseUEIsNotResponding, "")
}

// F: a Service Request answering the paging but rejected (here: nothing can
// be resumed) must not mark the DDN completed. It fails, and the S-GW gets a
// Failure Indication so the next downlink data opens a new DDN.
func TestDDNFailedWhenServiceRequestRejected(t *testing.T) {
	const addr = "10.10.40.20:36412"
	srv, mock, ue := newIdleDDNFixture(t, addr, config.PagingConfig{
		DDNEnabled: true, RetryInterval: time.Second, MaxAttempts: 1, TransactionTimeout: 5 * time.Second,
	})
	sendFIDDN(srv)
	if len(mock.ackCalls) != 1 || mock.ackCalls[0].cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("DDN not accepted: %+v", mock.ackCalls)
	}
	ue.Lock()
	ue.ENBGlobalID = ""
	ue.SGWU_IP = nil // tunnel incomplete: nothing can be resumed
	ue.PDNs["ims"].SGWU_TEID = 0
	mmec, mtmsi := ue.GUTI.MMEC, ue.GUTI.MTMSI
	ue.Unlock()

	srv.handleServiceRequest(newTempUE(srv, addr, 4700), mmec, mtmsi, nil, true, nil, buildSRPDU(1))

	if st, _ := ddnStatus(ue); st != uecontext.DDNPagingFailed {
		t.Fatalf("DDN status = %q, want %q", st, uecontext.DDNPagingFailed)
	}
	fis := waitFailureIndications(t, mock, 1, fiWaitTimeout)
	assertFI(t, fis[0], fiPeer, fiSGWS11TEID, gtpv2.CauseUnableToPageUE, "")
}
