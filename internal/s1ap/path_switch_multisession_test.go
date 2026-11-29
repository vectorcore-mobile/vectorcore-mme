package s1ap

import (
	"net"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

const (
	psTestSGWAddr      = "10.99.1.1:2123"
	psInternetS11TEID  = uint32(0xAABB1122)
	psIMSS11TEID       = uint32(0x11110006)
	psOldENBTEID       = uint32(0xDEAD0001)
	psIMSOldENBTEID    = uint32(0xDEAD0006)
	psDedicatedOldTEID = uint32(0xDEAD0007)
)

type capturedMBR struct {
	mmeUEID uint32
	req     *gtpv2.ModifyBearerRequest
}

// makeInternetIMSUE builds a UE with an internet PDN (EBI 5) and an IMS PDN
// (EBI 6) on separate S11 sessions, plus a dedicated IMS bearer (EBI 7).
func makeInternetIMSUE(srv *Server, addr string) *uecontext.Context {
	ue := makeConnectedUEWithBearer(srv, addr)
	ue.Lock()
	ue.SGWAddress = psTestSGWAddr
	ue.PDNs["internet"] = &uecontext.PDNContext{
		APN:             "internet",
		DefaultEBI:      5,
		SGWAddress:      psTestSGWAddr,
		SGWC_TEID:       psInternetS11TEID,
		SGWU_TEID:       ue.SGWU_TEID,
		SGWU_IP:         append(net.IP(nil), ue.SGWU_IP...),
		ENBU_TEID:       psOldENBTEID,
		ENBU_IP:         net.ParseIP("10.0.0.1").To4(),
		ERABEstablished: true,
	}
	ue.PDNs["ims"] = &uecontext.PDNContext{
		APN:             "ims",
		DefaultEBI:      6,
		SGWAddress:      psTestSGWAddr,
		SGWC_TEID:       psIMSS11TEID,
		SGWU_TEID:       0xCCDD0006,
		SGWU_IP:         net.ParseIP("10.99.1.2").To4(),
		ENBU_TEID:       psIMSOldENBTEID,
		ENBU_IP:         net.ParseIP("10.0.0.1").To4(),
		ERABEstablished: true,
	}
	ue.DedicatedBearers[7] = &uecontext.DedicatedBearerContext{
		AssignedEBI:     7,
		LinkedEBI:       6,
		SGWS1UTEID:      0xCCDD0007,
		SGWS1UIP:        net.ParseIP("10.99.1.2").To4(),
		ENBS1UTEID:      psDedicatedOldTEID,
		ENBS1UIP:        net.ParseIP("10.0.0.1").To4(),
		ERABEstablished: true,
	}
	ue.Unlock()
	return ue
}

func psTargetBearers() []pathSwitchBearer {
	ip := net.ParseIP("10.10.0.9").To4()
	return []pathSwitchBearer{
		{EBI: 5, TEID: 0x0A000005, IP: ip},
		{EBI: 6, TEID: 0x0A000006, IP: ip},
		{EBI: 7, TEID: 0x0A000007, IP: ip},
	}
}

// newManualMBRServer returns a server whose MBRs are captured, not answered.
func newManualMBRServer(t *testing.T) (*Server, chan capturedMBR) {
	t.Helper()
	mock := newMBRMock(nil)
	captured := make(chan capturedMBR, 8)
	mock.onMBR = func(mmeUEID uint32, req *gtpv2.ModifyBearerRequest) {
		captured <- capturedMBR{mmeUEID: mmeUEID, req: req}
	}
	return newPathSwitchTestServer(mock), captured
}

func takeMBRs(t *testing.T, ch chan capturedMBR, n int) map[uint32]capturedMBR {
	t.Helper()
	out := make(map[uint32]capturedMBR, n)
	for i := 0; i < n; i++ {
		select {
		case m := <-ch:
			out[m.req.SGWC_TEID] = m
		case <-time.After(time.Second):
			t.Fatalf("expected %d MBRs, got %d", n, i)
		}
	}
	select {
	case m := <-ch:
		t.Fatalf("unexpected extra MBR to TEID %#x", m.req.SGWC_TEID)
	case <-time.After(50 * time.Millisecond):
	}
	return out
}

func acceptMBR(srv *Server, m capturedMBR) {
	srv.HandleMBRResult(m.mmeUEID, m.req.CorrelationID, &gtpv2.ModifyBearerResponse{Cause: gtpv2.CauseRequestAccepted}, nil)
}

func expectNoS1AP(t *testing.T, ch chan []byte) {
	t.Helper()
	select {
	case raw := <-ch:
		t.Fatalf("unexpected S1AP PDU before all MBR responses: %02X", raw[0])
	case <-time.After(100 * time.Millisecond):
	}
}

func expectS1APOutcome(t *testing.T, ch chan []byte, want byte) {
	t.Helper()
	select {
	case raw := <-ch:
		if len(raw) == 0 || raw[0] != want {
			t.Fatalf("expected S1AP PDU type %02X, got % X", want, raw)
		}
	case <-time.After(time.Second):
		t.Fatalf("no S1AP PDU (want %02X)", want)
	}
}

func ebisOf(req *gtpv2.ModifyBearerRequest) []uint8 {
	out := make([]uint8, 0, len(req.Bearers))
	for _, b := range req.Bearers {
		out = append(out, b.EBI)
	}
	return out
}

func assertUEOnSourceENB(t *testing.T, ue *uecontext.Context) {
	t.Helper()
	ue.Lock()
	defer ue.Unlock()
	if ue.ENBS1APID != 100 {
		t.Errorf("ENBS1APID changed: %d", ue.ENBS1APID)
	}
	if ue.PDNs["internet"].ENBU_TEID != psOldENBTEID || ue.PDNs["ims"].ENBU_TEID != psIMSOldENBTEID {
		t.Errorf("PDN eNB TEIDs changed: internet=%#x ims=%#x", ue.PDNs["internet"].ENBU_TEID, ue.PDNs["ims"].ENBU_TEID)
	}
	if ue.DedicatedBearers[7].ENBS1UTEID != psDedicatedOldTEID {
		t.Errorf("dedicated eNB TEID changed: %#x", ue.DedicatedBearers[7].ENBS1UTEID)
	}
	if ue.NCC != 1 {
		t.Errorf("NCC advanced on failure: %d", ue.NCC)
	}
}

func TestPathSwitchMultiSession_OneMBRPerSessionAndAckAfterAll(t *testing.T) {
	srv, captured := newManualMBRServer(t)
	const addr = "10.20.1.1:36412"
	ch := setupSendCapture(srv, addr)
	ue := makeInternetIMSUE(srv, addr)
	mmeID := ue.MMEUES1APID

	srv.handlePathSwitchRequest(addr, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest},
		buildPathSwitchIEListMulti(mmeID, 700, psTargetBearers()...))

	mbrs := takeMBRs(t, captured, 2)
	internet, ok := mbrs[psInternetS11TEID]
	if !ok {
		t.Fatalf("no MBR for internet session")
	}
	ims, ok := mbrs[psIMSS11TEID]
	if !ok {
		t.Fatalf("no MBR for IMS session")
	}
	if got := ebisOf(internet.req); len(got) != 1 || got[0] != 5 {
		t.Fatalf("internet MBR EBIs = %v, want [5]", got)
	}
	if got := ebisOf(ims.req); len(got) != 2 || got[0] != 6 || got[1] != 7 {
		t.Fatalf("IMS MBR EBIs = %v, want [6 7]", got)
	}
	if internet.req.SGWAddress != psTestSGWAddr || ims.req.SGWAddress != psTestSGWAddr {
		t.Fatalf("unexpected S-GW addresses: %q %q", internet.req.SGWAddress, ims.req.SGWAddress)
	}

	acceptMBR(srv, internet)
	expectNoS1AP(t, ch)
	assertUEOnSourceENB(t, ue)

	acceptMBR(srv, ims)
	expectS1APOutcome(t, ch, 0x20)

	ue.Lock()
	defer ue.Unlock()
	if ue.ENBS1APID != 700 {
		t.Errorf("ENBS1APID = %d, want 700", ue.ENBS1APID)
	}
	if ue.PDNs["internet"].ENBU_TEID != 0x0A000005 || ue.PDNs["ims"].ENBU_TEID != 0x0A000006 {
		t.Errorf("PDN eNB TEIDs not switched: internet=%#x ims=%#x", ue.PDNs["internet"].ENBU_TEID, ue.PDNs["ims"].ENBU_TEID)
	}
	if ue.DedicatedBearers[7].ENBS1UTEID != 0x0A000007 {
		t.Errorf("dedicated eNB TEID not switched: %#x", ue.DedicatedBearers[7].ENBS1UTEID)
	}
	if ue.NCC != 2 {
		t.Errorf("NCC = %d, want 2", ue.NCC)
	}
}

func TestPathSwitchMultiSession_OneSessionRejectedSendsFailure(t *testing.T) {
	srv, captured := newManualMBRServer(t)
	const addr = "10.20.1.2:36412"
	ch := setupSendCapture(srv, addr)
	ue := makeInternetIMSUE(srv, addr)

	srv.handlePathSwitchRequest(addr, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest},
		buildPathSwitchIEListMulti(ue.MMEUES1APID, 701, psTargetBearers()...))

	mbrs := takeMBRs(t, captured, 2)
	acceptMBR(srv, mbrs[psInternetS11TEID])
	ims := mbrs[psIMSS11TEID]
	srv.HandleMBRResult(ims.mmeUEID, ims.req.CorrelationID,
		&gtpv2.ModifyBearerResponse{Cause: gtpv2.CauseContextNotFound}, errTestMBRRejected)

	expectS1APOutcome(t, ch, 0x40)
	assertUEOnSourceENB(t, ue)
}

func TestPathSwitchMultiSession_BearerLevelRejectSendsFailure(t *testing.T) {
	srv, captured := newManualMBRServer(t)
	const addr = "10.20.1.3:36412"
	ch := setupSendCapture(srv, addr)
	ue := makeInternetIMSUE(srv, addr)

	srv.handlePathSwitchRequest(addr, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest},
		buildPathSwitchIEListMulti(ue.MMEUES1APID, 702, psTargetBearers()...))

	mbrs := takeMBRs(t, captured, 2)
	acceptMBR(srv, mbrs[psInternetS11TEID])
	ims := mbrs[psIMSS11TEID]
	srv.HandleMBRResult(ims.mmeUEID, ims.req.CorrelationID, &gtpv2.ModifyBearerResponse{
		Cause: gtpv2.CauseRequestAcceptedPartially,
		ModifiedBearers: []gtpv2.ModifyBearerBearerResult{
			{EBI: 6, Cause: gtpv2.CauseRequestAccepted},
			{EBI: 7, Cause: gtpv2.CauseContextNotFound},
		},
	}, nil)

	expectS1APOutcome(t, ch, 0x40)
	assertUEOnSourceENB(t, ue)
}

func TestPathSwitchMultiSession_TimeoutSendsFailureAndLateResponseIgnored(t *testing.T) {
	prev := pathSwitchMBRTimeout
	pathSwitchMBRTimeout = 100 * time.Millisecond
	defer func() { pathSwitchMBRTimeout = prev }()

	srv, captured := newManualMBRServer(t)
	const addr = "10.20.1.4:36412"
	ch := setupSendCapture(srv, addr)
	ue := makeInternetIMSUE(srv, addr)

	srv.handlePathSwitchRequest(addr, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest},
		buildPathSwitchIEListMulti(ue.MMEUES1APID, 703, psTargetBearers()...))

	mbrs := takeMBRs(t, captured, 2)
	acceptMBR(srv, mbrs[psInternetS11TEID])
	expectS1APOutcome(t, ch, 0x40)
	assertUEOnSourceENB(t, ue)

	// A late response must not be treated as a legacy PDN Modify Bearer result.
	ue.Lock()
	ue.PDNs["ims"].State = "modify-bearer-pending"
	ue.Unlock()
	acceptMBR(srv, mbrs[psIMSS11TEID])
	ue.Lock()
	state := ue.PDNs["ims"].State
	ue.Unlock()
	if state != "modify-bearer-pending" {
		t.Fatalf("late path switch MBR response changed legacy PDN state to %q", state)
	}
	expectNoS1AP(t, ch)
}

func TestPathSwitchMultiSession_ConcurrentPathSwitchRejected(t *testing.T) {
	srv, captured := newManualMBRServer(t)
	const addr = "10.20.1.5:36412"
	ch := setupSendCapture(srv, addr)
	ue := makeInternetIMSUE(srv, addr)
	mmeID := ue.MMEUES1APID

	srv.handlePathSwitchRequest(addr, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest},
		buildPathSwitchIEListMulti(mmeID, 704, psTargetBearers()...))
	mbrs := takeMBRs(t, captured, 2)

	// Second request while the first is waiting for MBR responses.
	srv.handlePathSwitchRequest(addr, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest},
		buildPathSwitchIEListMulti(mmeID, 705, psTargetBearers()...))
	expectS1APOutcome(t, ch, 0x40)
	takeMBRs(t, captured, 0)

	acceptMBR(srv, mbrs[psInternetS11TEID])
	acceptMBR(srv, mbrs[psIMSS11TEID])
	expectS1APOutcome(t, ch, 0x20)

	ue.Lock()
	enbUEID := ue.ENBS1APID
	ue.Unlock()
	if enbUEID != 704 {
		t.Fatalf("ENBS1APID = %d, want 704 from the first Path Switch", enbUEID)
	}

	// The in-flight guard is released once the first Path Switch finishes.
	if _, busy := srv.pathSwitchInFlight.Load(mmeID); busy {
		t.Fatal("path switch in-flight guard not released")
	}
}

func TestPathSwitchMultiSession_SendErrorOnOneSessionSendsFailure(t *testing.T) {
	mock := newMBRMock(nil)
	srv := newPathSwitchTestServer(mock)
	const addr = "10.20.1.6:36412"
	ch := setupSendCapture(srv, addr)
	ue := makeInternetIMSUE(srv, addr)

	// Answer the internet session; make the IMS send fail locally.
	failing := &mbrSendFailOnTEID{inner: mock, failTEID: psIMSS11TEID}
	srv.s11 = failing

	srv.handlePathSwitchRequest(addr, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest},
		buildPathSwitchIEListMulti(ue.MMEUES1APID, 706, psTargetBearers()...))

	expectS1APOutcome(t, ch, 0x40)
	assertUEOnSourceENB(t, ue)
}

func TestPathSwitchMultiSession_UnknownSessionForBearerRejected(t *testing.T) {
	srv, captured := newManualMBRServer(t)
	const addr = "10.20.1.7:36412"
	ch := setupSendCapture(srv, addr)
	ue := makeInternetIMSUE(srv, addr)
	ue.Lock()
	ue.PDNs["ims"].SGWC_TEID = 0 // IMS PDN without an S11 session
	ue.Unlock()

	srv.handlePathSwitchRequest(addr, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest},
		buildPathSwitchIEListMulti(ue.MMEUES1APID, 707, psTargetBearers()...))

	expectS1APOutcome(t, ch, 0x40)
	takeMBRs(t, captured, 0)
	assertUEOnSourceENB(t, ue)
}

var errTestMBRRejected = &testMBRError{"s11: MBRsp cause 64"}

type testMBRError struct{ s string }

func (e *testMBRError) Error() string { return e.s }

// mbrSendFailOnTEID fails SendMBR for one S11 session and delegates the rest.
type mbrSendFailOnTEID struct {
	inner    *mbrMockS11
	failTEID uint32
}

func (m *mbrSendFailOnTEID) SendCSR(id uint32, r *gtpv2.CreateSessionRequest) error {
	return m.inner.SendCSR(id, r)
}
func (m *mbrSendFailOnTEID) SendDSR(id uint32, r *gtpv2.DeleteSessionRequest) error {
	return m.inner.SendDSR(id, r)
}
func (m *mbrSendFailOnTEID) SendMBR(id uint32, r *gtpv2.ModifyBearerRequest) error {
	if r.SGWC_TEID == m.failTEID {
		return &testMBRError{"s11: send failed"}
	}
	return m.inner.SendMBR(id, r)
}
