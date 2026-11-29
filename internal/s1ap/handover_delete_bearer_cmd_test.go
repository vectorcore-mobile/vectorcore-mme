package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

const dbcIMSLocalS11TEID = uint32(0x0C0C0006)

// notifyAndSwitch sends Handover Notify, accepts every session MBR and waits
// for the source release, returning the S11 mock.
func notifyAndSwitch(t *testing.T, srv *Server, captured chan capturedMBR, srcCh chan []byte, ue *uecontext.Context, sessions int) *mbrMockS11 {
	t.Helper()
	mock := srv.s11.(*mbrMockS11)
	srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(ue.MMEUES1APID, tgtENBID))
	mbrs := takeMBRs(t, captured, sessions)
	if n := len(mock.deleteBearerCommands()); n != 0 {
		t.Fatalf("%d Delete Bearer Commands sent before the S-GW switched the path", n)
	}
	for _, m := range mbrs {
		acceptMBR(srv, m)
	}
	expectSourceRelease(t, srcCh, 300*time.Millisecond)
	return mock
}

func TestHandoverNotify_NotAdmittedDedicatedBearerGetsDeleteBearerCommand(t *testing.T) {
	srv, captured, srcCh, ue := prepareMultiBearerHO(t,
		admittedTestItem{ebi: 5, teid: 0xBEEF0005},
		admittedTestItem{ebi: 6, teid: 0xBEEF0006},
	)
	mock := notifyAndSwitch(t, srv, captured, srcCh, ue, 2)

	cmds := mock.deleteBearerCommands()
	if len(cmds) != 1 {
		t.Fatalf("Delete Bearer Commands = %d, want 1", len(cmds))
	}
	cmd := cmds[0]
	if cmd.SGWAddress != mbSGWAddr || cmd.SGWC_TEID != mbIMSS11TEID {
		t.Fatalf("command sent to %q TEID %#x, want %q TEID %#x (IMS session)", cmd.SGWAddress, cmd.SGWC_TEID, mbSGWAddr, mbIMSS11TEID)
	}
	if got := cmd.EBIs(); len(got) != 1 || got[0] != 7 {
		t.Fatalf("command EBIs = %v, want [7]", got)
	}
	if cmd.MMEUEID != ue.MMEUES1APID {
		t.Fatalf("command MME UE ID = %d, want %d", cmd.MMEUEID, ue.MMEUES1APID)
	}
	// The bearer stays until the network deletes it.
	ue.Lock()
	defer ue.Unlock()
	if ue.DedicatedBearers[7] == nil {
		t.Fatal("voice bearer removed before the Delete Bearer Request")
	}
}

func TestHandoverNotify_AllAdmittedSendsNoDeleteBearerCommand(t *testing.T) {
	srv, captured, srcCh, ue := prepareMultiBearerHO(t, allAdmitted()...)
	mock := notifyAndSwitch(t, srv, captured, srcCh, ue, 2)
	time.Sleep(20 * time.Millisecond)
	if n := len(mock.deleteBearerCommands()); n != 0 {
		t.Fatalf("Delete Bearer Commands = %d, want 0", n)
	}
}

func TestHandoverNotify_NotAdmittedSecondaryDefaultDisconnectsPDN(t *testing.T) {
	// Only the primary PDN is admitted. The IMS default bearer cannot go in a
	// Delete Bearer Command, so the IMS PDN connection is released instead,
	// taking its voice bearer with it.
	srv, captured, srcCh, ue := prepareMultiBearerHO(t, admittedTestItem{ebi: 5, teid: 0xBEEF0005})
	mock := notifyAndSwitch(t, srv, captured, srcCh, ue, 1)

	if n := len(mock.deleteBearerCommands()); n != 0 {
		t.Fatalf("Delete Bearer Commands = %d, want 0 (bearer released with its PDN)", n)
	}
	waitFor(t, "IMS Delete Session Request", func() bool { return len(mock.deleteSessionRequests()) == 1 })
	dsr := mock.deleteSessionRequests()[0]
	if dsr.SGWC_TEID != mbIMSS11TEID || dsr.EBI != 6 {
		t.Fatalf("Delete Session Request TEID %#x EBI %d, want IMS session %#x EBI 6", dsr.SGWC_TEID, dsr.EBI, mbIMSS11TEID)
	}
	ue.Lock()
	ims := ue.PDNs["ims"]
	if ims == nil || !ims.DisconnectByNetwork || ims.State != "pdn-disconnect-delete-session-pending" {
		t.Fatalf("IMS PDN = %+v, want network disconnection awaiting DSRsp", ims)
	}
	ue.Unlock()

	srv.HandleDSRResult(ue.MMEUES1APID, 6, nil)
	ue.Lock()
	defer ue.Unlock()
	if ue.PDNs["ims"] != nil || ue.DedicatedBearers[7] != nil {
		t.Fatalf("IMS PDN or voice bearer kept after DSRsp: pdn=%v voice=%v", ue.PDNs["ims"], ue.DedicatedBearers[7])
	}
	if ue.PDNs["internet"] == nil {
		t.Fatal("primary PDN removed")
	}
}

func TestHandoverNotify_TriggeredDeleteBearerRequestDeactivatesWithoutERABRelease(t *testing.T) {
	srv, captured, srcCh, ue := prepareMultiBearerHO(t,
		admittedTestItem{ebi: 5, teid: 0xBEEF0005},
		admittedTestItem{ebi: 6, teid: 0xBEEF0006},
	)
	tgtCh := make(chan []byte, 16)
	srv.sends.Store(tgtAddr, (chan<- []byte)(tgtCh))
	ue.Lock()
	ue.PDNs["ims"].LocalS11TEID = dbcIMSLocalS11TEID
	ue.Unlock()
	mock := notifyAndSwitch(t, srv, captured, srcCh, ue, 2)
	cmds := mock.deleteBearerCommands()
	if len(cmds) != 1 {
		t.Fatalf("Delete Bearer Commands = %d, want 1", len(cmds))
	}

	// The P-GW answers with a triggered Delete Bearer Request (same seq).
	srv.HandleDeleteBearerRequest(mbSGWAddr, &gtpv2.DeleteBearerRequest{
		TEID: dbcIMSLocalS11TEID, SeqNum: gtpv2.CommandSeq(1), EBIs: []uint8{7},
	})
	raw, ok := waitMsg(tgtCh, 300*time.Millisecond)
	if !ok {
		t.Fatal("no Deactivate EPS Bearer Context Request to the target eNB")
	}
	if msg, err := pdu.Decode(raw); err != nil || msg.ProcedureCode != pdu.ProcDownlinkNASTransport {
		t.Fatalf("expected Downlink NAS Transport, got %+v (err %v)", msg, err)
	}

	// UE accepts: the bearer had no radio bearer, so no E-RAB Release.
	srv.handleDedicatedBearerNASResponse(ue, &esm.BearerProcedureResponse{
		MessageType: esm.MsgDeactivateEPSBearerContextAccept,
		EPSBearerID: 7,
	}, zap.NewNop())
	if raw, ok := waitMsg(tgtCh, 80*time.Millisecond); ok {
		t.Fatalf("unexpected S1AP to target after Deactivate Accept: proc %d", decodeProcCode(raw))
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.DedicatedBearers[7] != nil {
		t.Fatal("voice bearer not removed after the network-triggered deactivation")
	}
	if len(ue.PendingBearerTransactions) != 0 {
		t.Fatalf("pending bearer transactions left: %d", len(ue.PendingBearerTransactions))
	}
}

func TestHandleDeleteBearerFailureIndicationKeepsBearer(t *testing.T) {
	srv, captured, srcCh, ue := prepareMultiBearerHO(t,
		admittedTestItem{ebi: 5, teid: 0xBEEF0005},
		admittedTestItem{ebi: 6, teid: 0xBEEF0006},
	)
	notifyAndSwitch(t, srv, captured, srcCh, ue, 2)

	srv.HandleDeleteBearerFailureIndication(mbSGWAddr, ue.MMEUES1APID, []uint8{7}, &gtpv2.DeleteBearerFailureIndication{
		SeqNum: gtpv2.CommandSeq(1), Cause: gtpv2.CauseContextNotFound,
		Bearers: []gtpv2.DeleteBearerFailedBearer{{EBI: 7, Cause: gtpv2.CauseContextNotFound}},
	})
	srv.HandleDeleteBearerFailureIndication(mbSGWAddr, 0, nil, &gtpv2.DeleteBearerFailureIndication{Cause: gtpv2.CauseContextNotFound})

	ue.Lock()
	defer ue.Unlock()
	if ue.DedicatedBearers[7] == nil {
		t.Fatal("bearer removed after a Delete Bearer Failure Indication")
	}
}

func TestDeleteBearerCommandsSkipBearerAlreadyBeingDeleted(t *testing.T) {
	srv, _, _ := setupTwoENBServer(newMBRMock(nil))
	ue := makeMultiBearerHOUE(srv)
	ue.Lock()
	ue.PendingBearerTransactions = map[string]*uecontext.DedicatedBearerTransaction{
		"x": {Kind: bearerTxDelete, Bearers: map[uint8]*uecontext.DedicatedBearerContext{7: {AssignedEBI: 7}}},
	}
	cmds, skipped := srv.deleteBearerCommandsLocked(ue, []uint8{6, 7, 9}, "test")
	ue.Unlock()
	if len(cmds) != 0 {
		t.Fatalf("commands = %d, want 0", len(cmds))
	}
	if len(skipped) != 3 {
		t.Fatalf("skipped = %v, want [6 7 9]", skipped)
	}
}
