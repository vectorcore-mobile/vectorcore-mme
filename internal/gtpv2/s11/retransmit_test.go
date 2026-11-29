package s11

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
)

// recordingHandler records the request results the client delivers.
type recordingHandler struct {
	resolverHandler
	mu   sync.Mutex
	csr  []error
	dsr  []error
	mbrs int
}

func (h *recordingHandler) HandleCSRResult(_ uint32, _ *gtpv2.CreateSessionResponse, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.csr = append(h.csr, err)
}
func (h *recordingHandler) HandleDSRResult(_ uint32, _ uint8, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dsr = append(h.dsr, err)
}
func (h *recordingHandler) HandleMBRResult(uint32, string, *gtpv2.ModifyBearerResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.mbrs++
}

func (h *recordingHandler) dsrResults() []error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]error(nil), h.dsr...)
}

func (h *recordingHandler) csrResults() []error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]error(nil), h.csr...)
}

const testT3 = 30 * time.Millisecond

// newRetransmitClient starts a client on loopback and returns it with a
// fake S-GW socket.
func newRetransmitClient(t *testing.T, n3 int) (*Client, *recordingHandler, *net.UDPConn) {
	t.Helper()
	mme, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP mme: %v", err)
	}
	sgw, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sgw: %v", err)
	}
	h := &recordingHandler{}
	c := &Client{cfg: config.S11Config{T3Response: testT3, N3Requests: n3}, log: zap.NewNop(), conn: mme}
	c.SetHandler(h)
	go c.recvLoop()
	t.Cleanup(func() {
		_ = mme.Close()
		_ = sgw.Close()
	})
	return c, h, sgw
}

// readRequests collects the datagrams the fake S-GW receives within d.
func readRequests(t *testing.T, sgw *net.UDPConn, d time.Duration) ([][]byte, *net.UDPAddr) {
	t.Helper()
	var out [][]byte
	var from *net.UDPAddr
	deadline := time.Now().Add(d)
	buf := make([]byte, 2048)
	for {
		_ = sgw.SetReadDeadline(deadline)
		n, addr, err := sgw.ReadFromUDP(buf)
		if err != nil {
			return out, from
		}
		from = addr
		out = append(out, append([]byte(nil), buf[:n]...))
	}
}

func testDSR(sgw *net.UDPConn) *gtpv2.DeleteSessionRequest {
	return &gtpv2.DeleteSessionRequest{
		SGWAddress:   sgw.LocalAddr().String(),
		SGWC_TEID:    0x1234,
		EBI:          5,
		LocalS11TEID: 1,
		LocalS11IP:   net.IPv4(127, 0, 0, 1),
	}
}

func waitResults(t *testing.T, get func() []error, n int) []error {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if got := get(); len(got) >= n {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	return get()
}

// An unanswered request is resent N3 times, unchanged (same sequence
// number), then reported as timed out.
func TestUnansweredDSRRetransmittedThenTimesOut(t *testing.T) {
	c, h, sgw := newRetransmitClient(t, 2)
	if err := c.SendDSR(7, testDSR(sgw)); err != nil {
		t.Fatalf("SendDSR: %v", err)
	}
	reqs, _ := readRequests(t, sgw, 6*testT3)
	if len(reqs) != 3 {
		t.Fatalf("S-GW received %d Delete Session Requests, want 3 (1 + N3=2)", len(reqs))
	}
	for i := 1; i < len(reqs); i++ {
		if !bytes.Equal(reqs[i], reqs[0]) {
			t.Fatalf("retransmission %d differs from the original", i)
		}
	}
	res := waitResults(t, h.dsrResults, 1)
	if len(res) != 1 || !errors.Is(res[0], gtpv2.ErrRequestTimeout) {
		t.Fatalf("DSR results %v, want one ErrRequestTimeout", res)
	}
	if _, ok := c.pendingDSR.Load(uint32(1)); ok {
		t.Fatal("timed-out DSR still pending")
	}
}

// A response to a retransmission stops the retransmissions and is delivered
// once, with no timeout.
func TestDSRAnsweredAfterRetransmission(t *testing.T) {
	c, h, sgw := newRetransmitClient(t, 3)
	if err := c.SendDSR(7, testDSR(sgw)); err != nil {
		t.Fatalf("SendDSR: %v", err)
	}
	reqs, from := readRequests(t, sgw, testT3+testT3/2) // original + first retransmission
	if len(reqs) != 2 {
		t.Fatalf("S-GW received %d requests before answering, want 2", len(reqs))
	}
	msg, err := gtpv2.Decode(reqs[1])
	if err != nil {
		t.Fatalf("decode DSR: %v", err)
	}
	resp := gtpv2.Encode(&gtpv2.Message{Type: gtpv2.MsgDeleteSessionResponse, TEID: 1, SeqNum: msg.SeqNum,
		IEs: []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseRequestAccepted)}})
	if _, err := sgw.WriteToUDP(resp, from); err != nil {
		t.Fatalf("write DSRsp: %v", err)
	}
	more, _ := readRequests(t, sgw, 5*testT3)
	if len(more) != 0 {
		t.Fatalf("%d retransmissions after the response", len(more))
	}
	res := waitResults(t, h.dsrResults, 1)
	if len(res) != 1 || res[0] != nil {
		t.Fatalf("DSR results %v, want one success", res)
	}
}

// n3_requests 0 restores the old behaviour: one transmission, no timeout.
func TestRetransmissionDisabled(t *testing.T) {
	c, h, sgw := newRetransmitClient(t, 0)
	if err := c.SendDSR(7, testDSR(sgw)); err != nil {
		t.Fatalf("SendDSR: %v", err)
	}
	reqs, _ := readRequests(t, sgw, 5*testT3)
	if len(reqs) != 1 {
		t.Fatalf("S-GW received %d requests, want 1", len(reqs))
	}
	if res := h.dsrResults(); len(res) != 0 {
		t.Fatalf("DSR results %v, want none", res)
	}
}

// A Create Session Request timeout is reported to the attach.
func TestUnansweredCSRTimesOut(t *testing.T) {
	c, h, sgw := newRetransmitClient(t, 1)
	c.contactedSGW.Store(sgw.LocalAddr().String(), struct{}{})
	req := &gtpv2.CreateSessionRequest{SGWAddress: sgw.LocalAddr().String(), IMSI: "001010000000001", APN: "internet"}
	if err := c.SendCSR(9, req); err != nil {
		t.Fatalf("SendCSR: %v", err)
	}
	if reqs, _ := readRequests(t, sgw, 4*testT3); len(reqs) != 2 {
		t.Fatalf("S-GW received %d CSRs, want 2", len(reqs))
	}
	res := waitResults(t, h.csrResults, 1)
	if len(res) != 1 || !errors.Is(res[0], gtpv2.ErrRequestTimeout) {
		t.Fatalf("CSR results %v, want one ErrRequestTimeout", res)
	}
}

// A Modify Bearer Request is retransmitted, but its timeout is left to the
// procedure that sent it: no result is delivered, the entry is dropped.
func TestUnansweredMBRRetransmittedWithoutResult(t *testing.T) {
	c, h, sgw := newRetransmitClient(t, 2)
	req := &gtpv2.ModifyBearerRequest{SGWAddress: sgw.LocalAddr().String(), SGWC_TEID: 0x77, EBI: 5,
		ENBU_TEID: 1, ENBU_IP: net.IPv4(127, 0, 0, 1), RATType: gtpv2.RATTypeEUTRAN}
	if err := c.SendMBR(9, req); err != nil {
		t.Fatalf("SendMBR: %v", err)
	}
	if reqs, _ := readRequests(t, sgw, 6*testT3); len(reqs) != 3 {
		t.Fatalf("S-GW received %d MBRs, want 3", len(reqs))
	}
	time.Sleep(testT3)
	h.mu.Lock()
	mbrs := h.mbrs
	h.mu.Unlock()
	if mbrs != 0 {
		t.Fatalf("MBR results delivered: %d, want 0", mbrs)
	}
	n := 0
	c.pendingMBR.Range(func(any, any) bool { n++; return true })
	if n != 0 {
		t.Fatalf("%d MBRs still pending after the last T3", n)
	}
}

// A Delete Bearer Command is retransmitted and then stays remembered for its
// TTL, since its answer is a triggered request.
func TestDeleteBearerCommandRetransmittedAndKept(t *testing.T) {
	c, _, sgw := newRetransmitClient(t, 2)
	cmd := &gtpv2.DeleteBearerCommand{SGWAddress: sgw.LocalAddr().String(), SGWC_TEID: 0x55, MMEUEID: 3,
		Bearers: []gtpv2.DeleteBearerCommandBearer{{EBI: 7}}}
	seq, err := c.SendDeleteBearerCommand(cmd)
	if err != nil {
		t.Fatalf("SendDeleteBearerCommand: %v", err)
	}
	if reqs, _ := readRequests(t, sgw, 6*testT3); len(reqs) != 3 {
		t.Fatalf("S-GW received %d commands, want 3", len(reqs))
	}
	if _, ok := c.pendingDBC.Load(seq); !ok {
		t.Fatal("Delete Bearer Command dropped after its retransmissions")
	}
	c.pendingDBC.Delete(seq)
}
