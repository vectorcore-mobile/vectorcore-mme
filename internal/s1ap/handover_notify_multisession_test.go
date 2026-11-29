package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// prepareMultiBearerHO runs Handover Required and Request Ack for the
// multi-bearer UE with the given admitted E-RABs, consuming the Handover
// Request and Handover Command. MBRs are captured, not answered.
func prepareMultiBearerHO(t *testing.T, admitted ...admittedTestItem) (*Server, chan capturedMBR, chan []byte, *uecontext.Context) {
	t.Helper()
	mock := newMBRMock(nil)
	captured := make(chan capturedMBR, 8)
	mock.onMBR = func(mmeUEID uint32, req *gtpv2.ModifyBearerRequest) {
		captured <- capturedMBR{mmeUEID: mmeUEID, req: req}
	}
	srv, srcCh, tgtCh := setupTwoENBServer(mock)
	ue := makeMultiBearerHOUE(srv)
	startMultiBearerHO(t, srv, tgtCh, ue)
	srv.handleHandoverRequestAck(tgtAddr, &pdu.PDU{}, hoRequestAckIEs(ue.MMEUES1APID, buildERABAdmittedListMulti(admitted...)))
	if _, ok := waitMsg(srcCh, 200*time.Millisecond); !ok {
		t.Fatal("no Handover Command to source")
	}
	return srv, captured, srcCh, ue
}

func allAdmitted() []admittedTestItem {
	return []admittedTestItem{
		{ebi: 5, teid: 0xBEEF0005},
		{ebi: 6, teid: 0xBEEF0006},
		{ebi: 7, teid: 0xBEEF0007},
	}
}

func expectSourceRelease(t *testing.T, srcCh chan []byte, within time.Duration) {
	t.Helper()
	raw, ok := waitMsg(srcCh, within)
	if !ok {
		t.Fatal("no UE Context Release Command to source")
	}
	if decodePDUType(raw) != pdu.PDUTypeInitiatingMessage || decodeProcCode(raw) != pdu.ProcUEContextRelease {
		t.Fatalf("expected UE Context Release Command, got type %d proc %d", decodePDUType(raw), decodeProcCode(raw))
	}
}

func expectNoSourceMessage(t *testing.T, srcCh chan []byte) {
	t.Helper()
	if raw, ok := waitMsg(srcCh, 80*time.Millisecond); ok {
		t.Fatalf("unexpected message to source before all MBR responses: proc %d", decodeProcCode(raw))
	}
}

func assertUEOnTarget(t *testing.T, ue *uecontext.Context) {
	t.Helper()
	ue.Lock()
	defer ue.Unlock()
	if ue.ENBGlobalID != tgtAddr || ue.ENBS1APID != tgtENBID {
		t.Fatalf("UE binding = %q/%d, want %q/%d", ue.ENBGlobalID, ue.ENBS1APID, tgtAddr, tgtENBID)
	}
	if ue.HOState != uecontext.HOStateNone || ue.HOAdmittedBearers != nil {
		t.Fatalf("HO state not cleared: state=%d admitted=%v", ue.HOState, ue.HOAdmittedBearers)
	}
}

func TestHandoverNotify_OneMBRPerSessionAndSourceReleasedAfterAll(t *testing.T) {
	srv, captured, srcCh, ue := prepareMultiBearerHO(t, allAdmitted()...)
	ue.Lock()
	internetS11 := ue.SGWC_TEID
	origNCC := ue.NCC
	ue.Unlock()

	srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(ue.MMEUES1APID, tgtENBID))

	mbrs := takeMBRs(t, captured, 2)
	internet, ok := mbrs[internetS11]
	if !ok {
		t.Fatalf("no MBR for internet session %#x", internetS11)
	}
	ims, ok := mbrs[mbIMSS11TEID]
	if !ok {
		t.Fatalf("no MBR for IMS session %#x", mbIMSS11TEID)
	}
	if got := ebisOf(internet.req); len(got) != 1 || got[0] != 5 {
		t.Fatalf("internet MBR EBIs = %v, want [5]", got)
	}
	if got := ebisOf(ims.req); len(got) != 2 || got[0] != 6 || got[1] != 7 {
		t.Fatalf("IMS MBR EBIs = %v, want [6 7]", got)
	}
	for _, m := range []capturedMBR{internet, ims} {
		if m.req.SGWAddress != mbSGWAddr {
			t.Fatalf("MBR S-GW address = %q, want %q", m.req.SGWAddress, mbSGWAddr)
		}
		for _, b := range m.req.Bearers {
			if b.ENBU_TEID != 0xBEEF0000|uint32(b.EBI) || !b.ENBU_IP.Equal(mbTargetIP) {
				t.Fatalf("MBR bearer %d endpoint = %#x %v", b.EBI, b.ENBU_TEID, b.ENBU_IP)
			}
		}
	}

	// The binding moves at Notify; the source is released after the S-GW.
	assertUEOnTarget(t, ue)
	acceptMBR(srv, internet)
	expectNoSourceMessage(t, srcCh)
	acceptMBR(srv, ims)
	expectSourceRelease(t, srcCh, 300*time.Millisecond)

	ue.Lock()
	defer ue.Unlock()
	if ue.PDNs["internet"].ENBU_TEID != 0xBEEF0005 || ue.PDNs["ims"].ENBU_TEID != 0xBEEF0006 {
		t.Errorf("PDN eNB TEIDs = %#x/%#x", ue.PDNs["internet"].ENBU_TEID, ue.PDNs["ims"].ENBU_TEID)
	}
	if ue.DedicatedBearers[7].ENBS1UTEID != 0xBEEF0007 || !ue.DedicatedBearers[7].ENBS1UIP.Equal(mbTargetIP) {
		t.Errorf("voice bearer eNB endpoint = %#x %v", ue.DedicatedBearers[7].ENBS1UTEID, ue.DedicatedBearers[7].ENBS1UIP)
	}
	if ue.ENBU_TEID != 0xBEEF0005 {
		t.Errorf("legacy ENBU_TEID = %#x, want 0xBEEF0005", ue.ENBU_TEID)
	}
	if ue.NCC != (origNCC+1)%8 {
		t.Errorf("NCC = %d, want %d", ue.NCC, (origNCC+1)%8)
	}
}

func TestHandoverNotify_RejectedSessionStillReleasesSource(t *testing.T) {
	srv, captured, srcCh, ue := prepareMultiBearerHO(t, allAdmitted()...)
	ue.Lock()
	internetS11 := ue.SGWC_TEID
	ue.Unlock()

	srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(ue.MMEUES1APID, tgtENBID))
	mbrs := takeMBRs(t, captured, 2)
	acceptMBR(srv, mbrs[internetS11])
	ims := mbrs[mbIMSS11TEID]
	srv.HandleMBRResult(ims.mmeUEID, ims.req.CorrelationID,
		&gtpv2.ModifyBearerResponse{Cause: gtpv2.CauseContextNotFound}, errTestMBRRejected)

	expectSourceRelease(t, srcCh, 300*time.Millisecond)
	assertUEOnTarget(t, ue)
}

func TestHandoverNotify_TimeoutStillReleasesSource(t *testing.T) {
	prev := hoNotifyMBRTimeout
	hoNotifyMBRTimeout = 300 * time.Millisecond
	defer func() { hoNotifyMBRTimeout = prev }()

	srv, captured, srcCh, ue := prepareMultiBearerHO(t, allAdmitted()...)
	srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(ue.MMEUES1APID, tgtENBID))
	takeMBRs(t, captured, 2) // never answered

	expectNoSourceMessage(t, srcCh)
	expectSourceRelease(t, srcCh, 600*time.Millisecond)
	assertUEOnTarget(t, ue)
}

func TestHandoverNotify_NotAdmittedBearerNotSwitched(t *testing.T) {
	srv, captured, srcCh, ue := prepareMultiBearerHO(t,
		admittedTestItem{ebi: 5, teid: 0xBEEF0005},
		admittedTestItem{ebi: 6, teid: 0xBEEF0006},
	)
	ue.Lock()
	internetS11 := ue.SGWC_TEID
	ue.Unlock()

	srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(ue.MMEUES1APID, tgtENBID))
	mbrs := takeMBRs(t, captured, 2)
	if got := ebisOf(mbrs[mbIMSS11TEID].req); len(got) != 1 || got[0] != 6 {
		t.Fatalf("IMS MBR EBIs = %v, want [6]", got)
	}
	acceptMBR(srv, mbrs[internetS11])
	acceptMBR(srv, mbrs[mbIMSS11TEID])
	expectSourceRelease(t, srcCh, 300*time.Millisecond)

	ue.Lock()
	defer ue.Unlock()
	voice := ue.DedicatedBearers[7]
	if voice.ERABEstablished || voice.ENBS1UTEID != 0 || voice.ENBS1UIP != nil {
		t.Fatalf("not-admitted voice bearer still marked established: %+v", voice)
	}
	if !ue.PDNs["ims"].ERABEstablished || ue.PDNs["ims"].ENBU_TEID != 0xBEEF0006 {
		t.Fatalf("IMS default bearer = %+v", ue.PDNs["ims"])
	}
}

func TestHandoverNotify_SendErrorOnOneSessionStillReleasesSource(t *testing.T) {
	srv, captured, srcCh, ue := prepareMultiBearerHO(t, allAdmitted()...)
	inner := srv.s11.(*mbrMockS11)
	srv.s11 = &mbrSendFailOnTEID{inner: inner, failTEID: mbIMSS11TEID}
	ue.Lock()
	internetS11 := ue.SGWC_TEID
	ue.Unlock()

	srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(ue.MMEUES1APID, tgtENBID))
	mbrs := takeMBRs(t, captured, 1)
	acceptMBR(srv, mbrs[internetS11])

	expectSourceRelease(t, srcCh, 300*time.Millisecond)
	assertUEOnTarget(t, ue)
}

func TestHandoverNotify_DuplicateNotifyIgnored(t *testing.T) {
	srv, captured, srcCh, ue := prepareMultiBearerHO(t, allAdmitted()...)
	srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(ue.MMEUES1APID, tgtENBID))
	mbrs := takeMBRs(t, captured, 2)

	srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, buildHONotifyIEs(ue.MMEUES1APID, tgtENBID))
	takeMBRs(t, captured, 0)

	for _, m := range mbrs {
		acceptMBR(srv, m)
	}
	expectSourceRelease(t, srcCh, 300*time.Millisecond)
	if raw, ok := waitMsg(srcCh, 80*time.Millisecond); ok {
		t.Fatalf("second message to source after duplicate Notify: proc %d", decodeProcCode(raw))
	}
}
