package s1ap

import (
	"net"
	"sort"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

// pendingPDNReleaseEBIs returns the E-RABs of the pending PDN-disconnect
// E-RAB release, sorted.
func pendingPDNReleaseEBIs(ue *uecontext.Context) []uint8 {
	ue.Lock()
	defer ue.Unlock()
	var out []uint8
	for _, proc := range ue.PendingERABProcedures {
		if proc.ProcedureKind != "pdn_disconnect_bearers" {
			continue
		}
		for ebi := range proc.ExpectedEBIs {
			out = append(out, ebi)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func pdnState(ue *uecontext.Context, apn string) (string, bool) {
	ue.Lock()
	defer ue.Unlock()
	pdn := ue.PDNs[apn]
	if pdn == nil {
		return "", false
	}
	return pdn.State, true
}

// runPathSwitch drives a Path Switch Request for bearers, accepting every MBR.
func runPathSwitch(t *testing.T, bearers ...pathSwitchBearer) (*Server, *mbrMockS11, *uecontext.Context, chan []byte) {
	t.Helper()
	mock := newMBRMock(nil)
	srv := newPathSwitchTestServer(mock)
	mock.onMBR = func(mmeUEID uint32, req *gtpv2.ModifyBearerRequest) {
		go srv.HandleMBRResult(mmeUEID, req.CorrelationID, &gtpv2.ModifyBearerResponse{Cause: gtpv2.CauseRequestAccepted}, nil)
	}
	const addr = "10.20.9.1:36412"
	ch := setupSendCapture(srv, addr)
	ue := makeInternetIMSUE(srv, addr)
	srv.handlePathSwitchRequest(addr, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest},
		buildPathSwitchIEListMulti(ue.MMEUES1APID, 700, bearers...))
	return srv, mock, ue, ch
}

func TestPathSwitchOmittedSecondaryPDNIsDisconnected(t *testing.T) {
	srv, mock, ue, ch := runPathSwitch(t, psTargetBearers()[0]) // only EBI 5 switched
	expectS1APOutcome(t, ch, 0x20)                              // Path Switch Request Acknowledge

	waitFor(t, "IMS Delete Session Request", func() bool { return len(mock.deleteSessionRequests()) == 1 })
	dsr := mock.deleteSessionRequests()[0]
	if dsr.SGWC_TEID != psIMSS11TEID || dsr.EBI != 6 {
		t.Fatalf("DSR TEID %#x EBI %d, want IMS session %#x EBI 6", dsr.SGWC_TEID, dsr.EBI, psIMSS11TEID)
	}
	if n := len(mock.deleteBearerCommands()); n != 0 {
		t.Fatalf("Delete Bearer Commands = %d, want 0", n)
	}
	// The UE is told; the omitted E-RABs no longer exist at the target, so
	// none is released over S1.
	if got := nextNASType(t, ch); got != esm.MsgDeactivateEPSBearerContextRequest {
		t.Fatalf("NAS to UE = %#x, want Deactivate EPS Bearer Context Request", got)
	}
	if ebis := pendingPDNReleaseEBIs(ue); len(ebis) != 0 {
		t.Fatalf("E-RAB release for bearers the target never had: %v", ebis)
	}

	srv.HandleDSRResult(ue.MMEUES1APID, 6, nil)
	if _, ok := pdnState(ue, "ims"); ok {
		t.Fatal("IMS PDN kept after DSRsp")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.DedicatedBearers[7] != nil || ue.PDNs["internet"] == nil || ue.PDNs["internet"].ENBU_TEID != 0x0A000005 {
		t.Fatalf("after release: voice=%v internet=%+v", ue.DedicatedBearers[7], ue.PDNs["internet"])
	}
}

func TestPathSwitchOmittedDedicatedBearerGetsDeleteBearerCommand(t *testing.T) {
	_, mock, ue, ch := runPathSwitch(t, psTargetBearers()[:2]...) // 5 and 6, not 7
	expectS1APOutcome(t, ch, 0x20)
	waitFor(t, "Delete Bearer Command", func() bool { return len(mock.deleteBearerCommands()) == 1 })
	cmd := mock.deleteBearerCommands()[0]
	if cmd.SGWC_TEID != psIMSS11TEID || len(cmd.EBIs()) != 1 || cmd.EBIs()[0] != 7 {
		t.Fatalf("command TEID %#x EBIs %v, want IMS session [7]", cmd.SGWC_TEID, cmd.EBIs())
	}
	if n := len(mock.deleteSessionRequests()); n != 0 {
		t.Fatalf("Delete Session Requests = %d, want 0", n)
	}
	ue.Lock()
	defer ue.Unlock()
	if v := ue.DedicatedBearers[7]; v == nil || v.ERABEstablished || v.ENBS1UTEID != 0 {
		t.Fatalf("voice bearer = %+v, want kept without a radio bearer until the network deletes it", v)
	}
}

func TestPathSwitchWithoutAnyDefaultBearerFails(t *testing.T) {
	_, mock, ue, ch := runPathSwitch(t, psTargetBearers()[2]) // only dedicated EBI 7
	expectS1APOutcome(t, ch, 0x40)                            // Path Switch Request Failure
	if n := len(mock.deleteSessionRequests()) + len(mock.deleteBearerCommands()); n != 0 {
		t.Fatalf("S11 teardown sent after a failed Path Switch: %d", n)
	}
	assertUEOnSourceENB(t, ue)
}

func TestHandoverNotify_FailedSecondarySessionDisconnectsPDN(t *testing.T) {
	srv, captured, srcCh, ue := prepareMultiBearerHO(t, allAdmitted()...)
	mock := srv.s11.(*mbrMockS11)
	tgtCh := make(chan []byte, 16)
	srv.sends.Store(tgtAddr, (chan<- []byte)(tgtCh))
	ue.Lock()
	internetS11 := ue.SGWC_TEID
	ue.S1BindingState = uecontext.S1BindingActive // as set by the Initial UE Message
	ue.Unlock()

	srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(ue.MMEUES1APID, tgtENBID))
	mbrs := takeMBRs(t, captured, 2)
	acceptMBR(srv, mbrs[internetS11])
	ims := mbrs[mbIMSS11TEID]
	srv.HandleMBRResult(ims.mmeUEID, ims.req.CorrelationID, &gtpv2.ModifyBearerResponse{Cause: gtpv2.CauseContextNotFound}, errTestMBRRejected)
	expectSourceRelease(t, srcCh, 300*time.Millisecond)

	// The IMS bearers are up at the target, so their E-RABs are released
	// there before the session is deleted.
	if got := nextNASType(t, tgtCh); got != esm.MsgDeactivateEPSBearerContextRequest {
		t.Fatalf("NAS to UE = %#x, want Deactivate EPS Bearer Context Request", got)
	}
	waitFor(t, "IMS E-RAB release", func() bool { return len(pendingPDNReleaseEBIs(ue)) == 2 })
	if ebis := pendingPDNReleaseEBIs(ue); ebis[0] != 6 || ebis[1] != 7 {
		t.Fatalf("released E-RABs = %v, want [6 7]", ebis)
	}
	if st, _ := pdnState(ue, "ims"); st != "pdn-disconnect-erab-release-pending" {
		t.Fatalf("IMS PDN state = %q", st)
	}
	if n := len(mock.deleteSessionRequests()); n != 0 {
		t.Fatalf("DSR sent before the E-RAB release completed: %d", n)
	}
}

// The primary session was not switched (Context Not Found): it cannot be
// released on its own, so the UE is detached with "re-attach required" at
// the target eNB and every session is deleted.
func TestHandoverNotify_FailedPrimarySessionDetachesUE(t *testing.T) {
	srv, captured, srcCh, ue := prepareMultiBearerHO(t, allAdmitted()...)
	mock := srv.s11.(*mbrMockS11)
	tgtCh := make(chan []byte, 16)
	srv.sends.Store(tgtAddr, (chan<- []byte)(tgtCh))
	ue.Lock()
	internetS11 := ue.SGWC_TEID
	ue.Unlock()

	srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(ue.MMEUES1APID, tgtENBID))
	mbrs := takeMBRs(t, captured, 2)
	inet := mbrs[internetS11]
	srv.HandleMBRResult(inet.mmeUEID, inet.req.CorrelationID, &gtpv2.ModifyBearerResponse{Cause: gtpv2.CauseContextNotFound}, errTestMBRRejected)
	acceptMBR(srv, mbrs[mbIMSS11TEID])
	expectSourceRelease(t, srcCh, 300*time.Millisecond)

	if got := nextNASType(t, tgtCh); got != emm.MsgDetachRequest {
		t.Fatalf("NAS to UE = %#x, want Detach Request", got)
	}
	waitFor(t, "Delete Session Requests", func() bool { return len(mock.deleteSessionRequests()) == 2 })
	if n := len(mock.deleteBearerCommands()); n != 0 {
		t.Fatalf("Delete Bearer Commands = %d, want 0", n)
	}
	if st := emmState(ue); st != emm.StateDeregisteredInitiated {
		t.Fatalf("EMM state %s, want DEREGISTERED-INITIATED", st)
	}
	ue.Lock()
	ue.StopAllTimers()
	ue.Unlock()
}

func TestNetworkPDNDisconnectDSRFailureCleansUpLocally(t *testing.T) {
	srv, mock, ue, ch := runPathSwitch(t, psTargetBearers()[0])
	expectS1APOutcome(t, ch, 0x20)
	waitFor(t, "IMS Delete Session Request", func() bool { return len(mock.deleteSessionRequests()) == 1 })

	srv.HandleDSRResult(ue.MMEUES1APID, 6, errTestMBRRejected) // e.g. Context Not Found
	if _, ok := pdnState(ue, "ims"); ok {
		t.Fatal("IMS PDN stuck after a failed DSR")
	}
}

func TestNetworkPDNDisconnectLateDeactivateAcceptAbsorbed(t *testing.T) {
	srv, mock, ue, ch := runPathSwitch(t, psTargetBearers()[0])
	expectS1APOutcome(t, ch, 0x20)
	waitFor(t, "IMS Delete Session Request", func() bool { return len(mock.deleteSessionRequests()) == 1 })

	consumed := srv.handlePDNDisconnectBearerResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgDeactivateEPSBearerContextAccept, EPSBearerID: 6,
	}, zap.NewNop())
	if !consumed {
		t.Fatal("Deactivate Accept for the network disconnection not consumed")
	}
	time.Sleep(30 * time.Millisecond)
	if n := len(mock.deleteSessionRequests()); n != 1 {
		t.Fatalf("Delete Session Requests = %d after the late Accept, want 1", n)
	}
}

func TestPDNDisconnectReleasesDefaultBearerERAB(t *testing.T) {
	srv := newPathSwitchTestServer(newMBRMock(nil))
	const addr = "10.20.9.2:36412"
	setupSendCapture(srv, addr)
	ue := makeInternetIMSUE(srv, addr)
	ue.Lock()
	ue.S1BindingState = uecontext.S1BindingActive
	ims := ue.PDNs["ims"]
	ims.DisconnectRequested, ims.DisconnectNASAccepted = true, true
	ims.State = "pdn-disconnect-deactivate-accepted"
	ue.Unlock()

	srv.advancePDNDisconnectCleanup(ue, 6, zap.NewNop())
	if ebis := pendingPDNReleaseEBIs(ue); len(ebis) != 2 || ebis[0] != 6 || ebis[1] != 7 {
		t.Fatalf("PDN-disconnect E-RAB release = %v, want default and dedicated [6 7]", ebis)
	}
}

func TestPlanUnservedBearersClassification(t *testing.T) {
	srv := newPathSwitchTestServer(newMBRMock(nil))
	ue := makeInternetIMSUE(srv, "10.20.9.3:36412")
	ue.Lock()
	ue.DedicatedBearers[8] = &uecontext.DedicatedBearerContext{AssignedEBI: 8, LinkedEBI: 5, SGWS1UTEID: 1, SGWS1UIP: net.IPv4(10, 99, 1, 2).To4()}
	plan := srv.planUnservedBearersLocked(ue, []uint8{7, 6, 5, 8, 8}, "test")
	ue.Unlock()
	if !plan.primaryLost {
		t.Error("primary default (5) not reported")
	}
	if len(plan.disconnectPDNs) != 1 || plan.disconnectPDNs[0] != 6 {
		t.Errorf("disconnectPDNs = %v, want [6]", plan.disconnectPDNs)
	}
	if len(plan.deleteCommands) != 1 || cmdEBIs(plan.deleteCommands[0]) != "8" {
		t.Errorf("delete commands = %v, want one for [8] (7 goes with its PDN)", plan.deleteCommands)
	}
}

func cmdEBIs(c *gtpv2.DeleteBearerCommand) string {
	s := ""
	for i, e := range c.EBIs() {
		if i > 0 {
			s += ","
		}
		s += string(rune('0' + e))
	}
	return s
}
