package s1ap

import (
	"net"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

const (
	v1InternetS11 = uint32(0x1001)
	v1IMSS11      = uint32(0x3003)
)

// v1S11 records Create Session Requests, Delete Session Requests and Delete
// Bearer Commands.
type v1S11 struct {
	mu   sync.Mutex
	csrs []gtpv2.CreateSessionRequest
	dsrs []gtpv2.DeleteSessionRequest
	cmds []*gtpv2.DeleteBearerCommand
}

func (m *v1S11) SendCSR(_ uint32, r *gtpv2.CreateSessionRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.csrs = append(m.csrs, *r)
	return nil
}
func (m *v1S11) SendMBR(_ uint32, _ *gtpv2.ModifyBearerRequest) error { return nil }
func (m *v1S11) SendDSR(_ uint32, r *gtpv2.DeleteSessionRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dsrs = append(m.dsrs, *r)
	return nil
}
func (m *v1S11) SendDeleteBearerCommand(c *gtpv2.DeleteBearerCommand) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cmds = append(m.cmds, c)
	return gtpv2.CommandSeq(uint32(len(m.cmds))), nil
}
func (m *v1S11) counts() (csr, dsr, cmd int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.csrs), len(m.dsrs), len(m.cmds)
}
func (m *v1S11) lastDSR() gtpv2.DeleteSessionRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dsrs[len(m.dsrs)-1]
}

// addInternetIMS gives ue an internet primary PDN (EBI 5), an IMS PDN (EBI 6)
// and an IMS voice bearer (EBI 7), all established at NAS level and idle.
func addInternetIMS(ue *uecontext.Context) {
	ue.Lock()
	defer ue.Unlock()
	ue.APN, ue.DefaultEBI, ue.SGWC_TEID, ue.SGWU_TEID = "internet", 5, v1InternetS11, 0x2002
	ue.SGWAddress = "10.99.9.1:2123"
	ue.PDNs = map[string]*uecontext.PDNContext{
		"internet": {APN: "internet", DefaultEBI: 5, SGWAddress: "10.99.9.1:2123", SGWC_TEID: v1InternetS11, SGWU_TEID: 0x2002,
			SGWU_IP: net.IPv4(10, 99, 9, 2).To4(), NASAccepted: true, ModifyBearerAccepted: true, State: "idle"},
		"ims": {APN: "ims", DefaultEBI: 6, SGWAddress: "10.99.9.1:2123", SGWC_TEID: v1IMSS11, SGWU_TEID: 0x4004,
			SGWU_IP: net.IPv4(10, 99, 9, 2).To4(), NASAccepted: true, ModifyBearerAccepted: true, State: "idle"},
	}
	ue.DedicatedBearers = map[uint8]*uecontext.DedicatedBearerContext{
		7: {AssignedEBI: 7, LinkedEBI: 6, QCI: 1, SGWS1UTEID: 0x7777, SGWS1UIP: net.IPv4(10, 99, 9, 2).To4(), NASAccepted: true, State: "idle"},
	}
	ue.SubscriberAPNs = []string{"internet", "ims"}
	ue.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
		"internet": {ServiceSelection: "internet", PDNType: gtpv2.PDNTypeIPv4, QCI: 9, ARPPriority: 8, APNAMBRUp: 100000, APNAMBRDown: 100000},
		"ims":      {ServiceSelection: "ims", PDNType: gtpv2.PDNTypeIPv4, QCI: 5, ARPPriority: 1, APNAMBRUp: 100000, APNAMBRDown: 100000},
	}
}

// idleTAUWithStatus sends a periodic idle TAU carrying the given EPS bearer
// context status octets and returns the TAU Accept's bitmap.
func idleTAUWithStatus(t *testing.T, srv *Server, ch chan []byte, addr string, guti *emm.GUTI, b0, b1 byte) uint16 {
	t.Helper()
	temp := newTempUE(srv, addr, 6100)
	srv.handleIdleTAUMessage(temp, nil, append(buildPlainTAUNASPDU(emm.EPSUpdateTypePeriodic, guti), 0x57, 0x02, b0, b1))
	for {
		_, nasPDU, ok := nextS1AP(t, ch, 300*time.Millisecond)
		if !ok {
			t.Fatal("no TAU Accept")
		}
		plain := nasPDU
		if len(nasPDU) > 6 && nasPDU[0]>>4 != 0 {
			plain = nasPDU[6:]
		}
		if len(plain) < 2 || plain[1] != emm.MsgTrackingAreaUpdateAccept {
			continue
		}
		accept, err := emm.DecodeTAUAccept(plain)
		if err != nil || accept.EPSBearerStatus == nil {
			t.Fatalf("TAU Accept decode: %v status=%v", err, accept)
		}
		return accept.EPSBearerStatus.Bitmap
	}
}

func newV1TAUFixture(t *testing.T, addr string) (*Server, *v1S11, *uecontext.Context, chan []byte, *emm.GUTI) {
	t.Helper()
	srv := newTAUTestServer()
	mock := &v1S11{}
	srv.s11 = mock
	ch := setupSendCapture(srv, addr)
	ue, guti := makeRegisteredUEWithNullKeys(srv, addr)
	ue.Lock()
	ue.ENBGlobalID, ue.ENBS1APID = "", 0
	ue.SetECMState(emm.ECMIdle)
	ue.Unlock()
	addInternetIMS(ue)
	return srv, mock, ue, ch, guti
}

func TestTAUReportedInactiveIMSIsDeactivatedLocally(t *testing.T) {
	srv, mock, ue, ch, guti := newV1TAUFixture(t, "10.10.95.1:36412")

	bitmap := idleTAUWithStatus(t, srv, ch, "10.10.95.1:36412", guti, 0x20, 0x00) // only EBI 5
	if bitmap != 1<<5 {
		t.Fatalf("TAU Accept bitmap %#x, want only EBI 5", bitmap)
	}
	if _, dsr, cmd := mock.counts(); dsr != 1 || cmd != 0 {
		t.Fatalf("DSR=%d DeleteBearerCommand=%d, want 1 DSR (IMS session) and no command", dsr, cmd)
	}
	if d := mock.lastDSR(); d.SGWC_TEID != v1IMSS11 || d.EBI != 6 {
		t.Fatalf("DSR TEID %#x EBI %d, want IMS session", d.SGWC_TEID, d.EBI)
	}
	// No ESM signalling to the UE: no further downlink NAS (the normal
	// post-TAU UE Context Release may follow).
	for {
		proc, nasPDU, ok := nextS1AP(t, ch, 60*time.Millisecond)
		if !ok {
			break
		}
		if proc == pdu.ProcDownlinkNASTransport {
			t.Fatalf("unexpected downlink NAS after TAU Accept: %x", nasPDU)
		}
	}
	srv.HandleDSRResult(ue.MMEUES1APID, 6, nil)
	ue.Lock()
	defer ue.Unlock()
	if ue.PDNs["ims"] != nil || ue.DedicatedBearers[7] != nil {
		t.Fatal("IMS PDN or its voice bearer kept after local deactivation")
	}
	if ue.PDNs["internet"] == nil {
		t.Fatal("primary PDN removed")
	}
}

func TestTAUReportedInactiveDedicatedBearerGetsDeleteBearerCommand(t *testing.T) {
	srv, mock, ue, ch, guti := newV1TAUFixture(t, "10.10.95.2:36412")

	bitmap := idleTAUWithStatus(t, srv, ch, "10.10.95.2:36412", guti, 0x60, 0x00) // EBI 5 and 6, not 7
	if bitmap != 1<<5|1<<6 {
		t.Fatalf("TAU Accept bitmap %#x, want EBI 5 and 6", bitmap)
	}
	mock.mu.Lock()
	cmds := mock.cmds
	dsrs := len(mock.dsrs)
	mock.mu.Unlock()
	if dsrs != 0 || len(cmds) != 1 || cmds[0].SGWC_TEID != v1IMSS11 || len(cmds[0].EBIs()) != 1 || cmds[0].EBIs()[0] != 7 {
		t.Fatalf("dsrs=%d commands=%+v, want one Delete Bearer Command for EBI 7 on the IMS session", dsrs, cmds)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.DedicatedBearers[7] != nil || ue.PDNs["ims"] == nil {
		t.Fatal("voice bearer kept or IMS PDN removed")
	}
}

func TestTAUReportedInactivePrimaryIsKept(t *testing.T) {
	srv, mock, ue, ch, guti := newV1TAUFixture(t, "10.10.95.3:36412")

	idleTAUWithStatus(t, srv, ch, "10.10.95.3:36412", guti, 0xC0, 0x00) // EBI 6 and 7, not the primary 5
	if _, dsr, _ := mock.counts(); dsr != 0 {
		t.Fatalf("DSR=%d, want 0 (primary PDN is not deactivated)", dsr)
	}
	ue.Lock()
	defer ue.Unlock()
	if p := ue.PDNs["internet"]; p == nil || p.DisconnectRequested {
		t.Fatalf("primary PDN = %+v, want kept", p)
	}
}

func TestExtendedServiceRequestReportedInactiveIMSIsDeactivated(t *testing.T) {
	srv := newTAUTestServer()
	mock := &v1S11{}
	srv.s11 = mock
	const addr = "10.10.95.4:36412"
	setupSendCapture(srv, addr)
	ue := newTempUE(srv, addr, 6200)
	addInternetIMS(ue)
	ue.Lock()
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.Unlock()

	// Packet-services ESR with S-TMSI and EPS bearer context status = EBI 5.
	body := []byte{0x08, 0x05, 0xF4, 0x3F, 0xC8, 0x44, 0xD0, 0x57, 0x02, 0x20, 0x00}
	_ = srv.processExtendedServiceRequest(ue, body, zap.NewNop())
	if _, dsr, _ := mock.counts(); dsr != 1 || mock.lastDSR().SGWC_TEID != v1IMSS11 {
		t.Fatalf("DSR count %d, want the IMS session deleted", dsr)
	}
}

// --- V1b: no ESM #31 lockout -------------------------------------------------

func newV1bFixture(t *testing.T, addr string) (*Server, *v1S11, *uecontext.Context, chan []byte) {
	t.Helper()
	srv := newTAUTestServer()
	mock := &v1S11{}
	srv.s11 = mock
	srv.pdnReplacementTimeout = 80 * time.Millisecond
	ch := setupSendCapture(srv, addr)
	ue := newTempUE(srv, addr, 6300)
	addInternetIMS(ue)
	ue.Lock()
	ue.IMSI = "311435000070599"
	ue.KNASint, ue.KNASenc = make([]byte, 16), make([]byte, 16)
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMConnected)
	ue.Unlock()
	return srv, mock, ue, ch
}

func sendIMSPDNRequest(t *testing.T, srv *Server, ue *uecontext.Context, pti byte) {
	t.Helper()
	result := &nas.DecodeResult{Plain: []byte{0x02, pti, esm.MsgPDNConnectivityRequest, 0x31, 0x28, 0x04, 0x03, 'i', 'm', 's'}}
	if err := srv.processESM(ue, result, zap.NewNop()); err != nil {
		t.Fatalf("processESM: %v", err)
	}
}

func expectNoESMReject(t *testing.T, ch chan []byte) {
	t.Helper()
	for {
		_, nasPDU, ok := nextS1AP(t, ch, 60*time.Millisecond)
		if !ok {
			return
		}
		plain := nasPDU
		if len(nasPDU) > 6 && nasPDU[0]>>4 != 0 {
			plain = nasPDU[6:]
		}
		if len(plain) >= 3 && plain[2] == esm.MsgPDNConnectivityReject {
			t.Fatalf("PDN Connectivity Reject sent: %x", plain)
		}
	}
}

func TestStalePDNReplacedInsteadOfRejected(t *testing.T) {
	srv, mock, ue, ch := newV1bFixture(t, "10.10.96.1:36412")

	sendIMSPDNRequest(t, srv, ue, 0x01)
	expectNoESMReject(t, ch)
	if csr, dsr, _ := mock.counts(); dsr != 1 || csr != 0 {
		t.Fatalf("CSR=%d DSR=%d, want the old IMS session deleted first and no CSR yet", csr, dsr)
	}
	if d := mock.lastDSR(); d.SGWC_TEID != v1IMSS11 {
		t.Fatalf("DSR TEID %#x, want old IMS session", d.SGWC_TEID)
	}

	srv.HandleDSRResult(ue.MMEUES1APID, 6, nil)
	if csr, _, _ := mock.counts(); csr != 1 {
		t.Fatalf("CSR=%d after the old session was deleted, want 1", csr)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.DedicatedBearers[7] != nil {
		t.Fatal("old voice bearer kept")
	}
	if ue.PendingPDN == nil || ue.PendingPDN.APN != "ims" {
		t.Fatalf("PendingPDN = %+v, want the new IMS PDN", ue.PendingPDN)
	}
}

func TestStalePDNAlreadyReleasingDefersRequest(t *testing.T) {
	srv, mock, ue, ch := newV1bFixture(t, "10.10.96.2:36412")
	ue.Lock()
	ims := ue.PDNs["ims"]
	ims.DisconnectRequested, ims.DisconnectByNetwork, ims.DisconnectNASAccepted = true, true, true
	ims.State = "pdn-disconnect-delete-session-pending" // e.g. after a TAU bearer sync
	ue.Unlock()

	sendIMSPDNRequest(t, srv, ue, 0x01)
	expectNoESMReject(t, ch)
	if csr, dsr, _ := mock.counts(); csr != 0 || dsr != 0 {
		t.Fatalf("CSR=%d DSR=%d, want nothing new while the old release completes", csr, dsr)
	}
	srv.HandleDSRResult(ue.MMEUES1APID, 6, nil)
	if csr, _, _ := mock.counts(); csr != 1 {
		t.Fatalf("CSR=%d, want 1 once the old PDN is gone", csr)
	}
}

func TestStalePDNReplacementTimesOut(t *testing.T) {
	srv, mock, ue, ch := newV1bFixture(t, "10.10.96.3:36412")
	sendIMSPDNRequest(t, srv, ue, 0x01)
	expectNoESMReject(t, ch)
	// No Delete Session Response ever arrives.
	waitFor(t, "CSR after replacement timeout", func() bool { csr, _, _ := mock.counts(); return csr == 1 })
}

func TestStalePDNRepeatedRequestReplacesWaitingOne(t *testing.T) {
	srv, mock, ue, ch := newV1bFixture(t, "10.10.96.4:36412")
	srv.pdnReplacementTimeout = time.Second
	sendIMSPDNRequest(t, srv, ue, 0x01)
	sendIMSPDNRequest(t, srv, ue, 0x02) // UE retries
	expectNoESMReject(t, ch)
	srv.HandleDSRResult(ue.MMEUES1APID, 6, nil)
	if csr, dsr, _ := mock.counts(); csr != 1 || dsr != 1 {
		t.Fatalf("CSR=%d DSR=%d, want one of each", csr, dsr)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.PendingPDN == nil || ue.PendingPDN.ProcedureTransactionID != 0x02 {
		t.Fatalf("PendingPDN = %+v, want the latest request (PTI 2)", ue.PendingPDN)
	}
}

func TestPrimaryPDNRequestStillRejected(t *testing.T) {
	srv, mock, ue, ch := newV1bFixture(t, "10.10.96.5:36412")
	result := &nas.DecodeResult{Plain: []byte{0x02, 0x01, esm.MsgPDNConnectivityRequest, 0x31,
		0x28, 0x09, 0x08, 'i', 'n', 't', 'e', 'r', 'n', 'e', 't'}}
	_ = srv.processESM(ue, result, zap.NewNop())
	_, nasPDU, ok := nextS1AP(t, ch, 300*time.Millisecond)
	if !ok {
		t.Fatal("no answer")
	}
	plain := nasPDU
	if len(nasPDU) > 6 && nasPDU[0]>>4 != 0 {
		plain = nasPDU[6:]
	}
	if len(plain) < 3 || plain[2] != esm.MsgPDNConnectivityReject {
		t.Fatalf("got %x, want PDN Connectivity Reject for the primary APN", plain)
	}
	if csr, dsr, _ := mock.counts(); csr+dsr != 0 {
		t.Fatalf("CSR=%d DSR=%d for a primary APN request, want none", csr, dsr)
	}
}
