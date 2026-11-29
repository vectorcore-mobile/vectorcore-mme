package s11

import (
	"net"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
)

type dbcHandler struct {
	resolverHandler
	mu      sync.Mutex
	dbr     []*gtpv2.DeleteBearerRequest
	fiUE    []uint32
	fiEBIs  [][]uint8
	fiCause []uint8
}

func (h *dbcHandler) HandleDeleteBearerRequest(_ string, req *gtpv2.DeleteBearerRequest) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dbr = append(h.dbr, req)
}

func (h *dbcHandler) HandleDeleteBearerFailureIndication(_ string, mmeUEID uint32, ebis []uint8, fi *gtpv2.DeleteBearerFailureIndication) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.fiUE = append(h.fiUE, mmeUEID)
	h.fiEBIs = append(h.fiEBIs, ebis)
	h.fiCause = append(h.fiCause, fi.Cause)
}

func newDBCTestClient(t *testing.T) (*Client, *dbcHandler, *net.UDPConn) {
	t.Helper()
	mme, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP mme: %v", err)
	}
	t.Cleanup(func() { mme.Close() })
	sgw, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sgw: %v", err)
	}
	t.Cleanup(func() { sgw.Close() })
	h := &dbcHandler{}
	c := &Client{log: zap.NewNop(), conn: mme}
	c.SetHandler(h)
	return c, h, sgw
}

func sendTestDBC(t *testing.T, c *Client, sgw *net.UDPConn) *gtpv2.Message {
	t.Helper()
	seq, err := c.SendDeleteBearerCommand(&gtpv2.DeleteBearerCommand{
		SGWAddress: sgw.LocalAddr().String(),
		SGWC_TEID:  0xAABB0006,
		Bearers:    []gtpv2.DeleteBearerCommandBearer{{EBI: 7}},
		MMEUEID:    42,
		Reason:     "test",
	})
	if err != nil {
		t.Fatalf("SendDeleteBearerCommand: %v", err)
	}
	buf := make([]byte, 1500)
	_ = sgw.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := sgw.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no command received: %v", err)
	}
	msg, err := gtpv2.Decode(buf[:n])
	if err != nil {
		t.Fatalf("Decode command: %v", err)
	}
	if msg.Type != gtpv2.MsgDeleteBearerCommand || msg.TEID != 0xAABB0006 || msg.SeqNum != seq {
		t.Fatalf("command type=%d teid=%#x seq=%#x (returned %#x)", msg.Type, msg.TEID, msg.SeqNum, seq)
	}
	if msg.SeqNum&gtpv2.CommandSeqFlag == 0 {
		t.Fatalf("command seq %#x lacks the Command MSB", msg.SeqNum)
	}
	return msg
}

func pendingDBCCount(c *Client) int {
	n := 0
	c.pendingDBC.Range(func(_, _ any) bool { n++; return true })
	return n
}

func TestDeleteBearerCommandTriggeredRequestClearsPending(t *testing.T) {
	c, h, sgw := newDBCTestClient(t)
	cmd := sendTestDBC(t, c, sgw)
	if pendingDBCCount(c) != 1 {
		t.Fatalf("pending commands = %d, want 1", pendingDBCCount(c))
	}

	dbr := gtpv2.Encode(&gtpv2.Message{
		Type:   gtpv2.MsgDeleteBearerRequest,
		TEID:   0x0F0E0D0C,
		SeqNum: cmd.SeqNum, // triggered: same sequence number (TS 29.274 §7.6)
		IEs:    []gtpv2.IE{gtpv2.EncodeEBI(7, 0)},
	})
	c.dispatch(dbr, sgw.LocalAddr().(*net.UDPAddr))

	if pendingDBCCount(c) != 0 {
		t.Fatal("triggered Delete Bearer Request did not clear the pending command")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.dbr) != 1 || h.dbr[0].SeqNum != cmd.SeqNum || len(h.dbr[0].EBIs) != 1 || h.dbr[0].EBIs[0] != 7 {
		t.Fatalf("Delete Bearer Request not delivered to handler: %+v", h.dbr)
	}
}

func TestDeleteBearerFailureIndicationReachesHandler(t *testing.T) {
	c, h, sgw := newDBCTestClient(t)
	cmd := sendTestDBC(t, c, sgw)

	fi := gtpv2.Encode(&gtpv2.Message{
		Type:   gtpv2.MsgDeleteBearerFailureIndication,
		TEID:   0x0F0E0D0C,
		SeqNum: cmd.SeqNum,
		IEs: []gtpv2.IE{
			gtpv2.EncodeCause(gtpv2.CauseContextNotFound),
			gtpv2.EncodeGrouped(gtpv2.IETypeBearerContext, 0, []gtpv2.IE{gtpv2.EncodeEBI(7, 0), gtpv2.EncodeCause(gtpv2.CauseContextNotFound)}),
		},
	})
	c.dispatch(fi, sgw.LocalAddr().(*net.UDPAddr))

	if pendingDBCCount(c) != 0 {
		t.Fatal("Failure Indication did not clear the pending command")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.fiUE) != 1 || h.fiUE[0] != 42 || len(h.fiEBIs[0]) != 1 || h.fiEBIs[0][0] != 7 || h.fiCause[0] != gtpv2.CauseContextNotFound {
		t.Fatalf("handler got ue=%v ebis=%v causes=%v", h.fiUE, h.fiEBIs, h.fiCause)
	}
}

func TestDeleteBearerFailureIndicationUnknownSeq(t *testing.T) {
	c, h, sgw := newDBCTestClient(t)
	fi := gtpv2.Encode(&gtpv2.Message{
		Type:   gtpv2.MsgDeleteBearerFailureIndication,
		SeqNum: 0x800777,
		IEs:    []gtpv2.IE{gtpv2.EncodeCause(gtpv2.CauseContextNotFound)},
	})
	c.dispatch(fi, sgw.LocalAddr().(*net.UDPAddr))
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.fiUE) != 1 || h.fiUE[0] != 0 || h.fiEBIs[0] != nil {
		t.Fatalf("unknown-seq FI: ue=%v ebis=%v", h.fiUE, h.fiEBIs)
	}
}

func TestDeleteBearerCommandUnansweredExpires(t *testing.T) {
	old := deleteBearerCommandTTL
	deleteBearerCommandTTL = 30 * time.Millisecond
	t.Cleanup(func() { deleteBearerCommandTTL = old })

	c, _, sgw := newDBCTestClient(t)
	sendTestDBC(t, c, sgw)
	deadline := time.Now().Add(time.Second)
	for pendingDBCCount(c) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("unanswered Delete Bearer Command never expired")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSendDeleteBearerCommandRejectsEmpty(t *testing.T) {
	c, _, sgw := newDBCTestClient(t)
	if _, err := c.SendDeleteBearerCommand(&gtpv2.DeleteBearerCommand{SGWAddress: sgw.LocalAddr().String()}); err == nil {
		t.Fatal("expected error for command without bearers")
	}
	if pendingDBCCount(c) != 0 {
		t.Fatal("empty command left a pending entry")
	}
}
