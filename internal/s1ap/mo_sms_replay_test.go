package s1ap

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	smsservice "github.com/vectorcore/mme/internal/sms"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

// replayTransport counts MO-Forward requests. Each call takes the next
// error from errs (nil when exhausted); gate, when set, blocks the call.
type replayTransport struct {
	mu     sync.Mutex
	calls  int
	errs   []error
	smrpui []byte
	gate   chan struct{}
}

func (t *replayTransport) SendMobileOriginatedSMS(ctx context.Context, _ *smsservice.MORequest) (*smsservice.MOResult, error) {
	t.mu.Lock()
	t.calls++
	var err error
	if len(t.errs) > 0 {
		err, t.errs = t.errs[0], t.errs[1:]
	}
	gate := t.gate
	t.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err != nil {
		return nil, err
	}
	return &smsservice.MOResult{SMRPUI: append([]byte(nil), t.smrpui...)}, nil
}

func (t *replayTransport) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.calls
}

// moTestCPData is a UL NAS Transport SMS container (container length, then
// CP-DATA with RP-DATA) for CP transaction identifier ti and RP-DATA variant.
func moTestCPData(t *testing.T, ti uint8, variant byte) []byte {
	t.Helper()
	pdu, err := hex.DecodeString("07632129011e00030007915155000000f01205240b816157022138f4000005d4f29c0e02")
	if err != nil {
		t.Fatal(err)
	}
	body := append([]byte(nil), pdu[2:]...)
	body[1] = ti<<4 | 0x09
	body[len(body)-1] ^= variant // a different message text
	return body
}

func moTestFinalCPAck(ti uint8) []byte { return []byte{2, ti<<4 | 0x09, 0x04} }

func newMOReplayFixture(t *testing.T, transport *replayTransport, imsi string) (*Server, *uecontext.Context, chan []byte) {
	t.Helper()
	manager := uecontext.NewManager()
	ue := manager.Allocate()
	ue.Lock()
	ue.IMSI = imsi
	ue.MSISDN = "15551230000"
	ue.ENBGlobalID = "test-enb"
	ue.ENBS1APID = 1
	ue.SMSRegistrationState = uecontext.SMSRegistrationRegistered
	ue.Unlock()
	manager.Register(ue)
	s := &Server{ueManager: manager, sms: smsservice.New(transport), log: zap.NewNop(), nextMTSMSTI: make(map[string]uint8)}
	downlink := make(chan []byte, 32)
	s.sends.Store("test-enb", (chan<- []byte)(downlink))
	return s, ue, downlink
}

// completeMO waits for the transaction on ti to reach its final CP-ACK state
// and sends that CP-ACK.
func completeMO(t *testing.T, s *Server, ue *uecontext.Context, imsi string, ti uint8) {
	t.Helper()
	waitFor(t, "MO transaction waiting for final CP-ACK", func() bool {
		v, ok := s.pendingMOSMS.Load(moSMSKey(imsi, ti))
		if !ok {
			return false
		}
		tx := v.(*pendingMOSMS)
		tx.mu.Lock()
		defer tx.mu.Unlock()
		return tx.state == moSMSWaitingFinalCPAck
	})
	if err := s.processUplinkSMS(ue, moTestFinalCPAck(ti)); err != nil {
		t.Fatalf("final CP-ACK: %v", err)
	}
}

func drain(ch chan []byte) [][]byte {
	var out [][]byte
	for {
		select {
		case b := <-ch:
			out = append(out, b)
		case <-time.After(50 * time.Millisecond):
			return out
		}
	}
}

func TestMOSMSReplayAfterCompletionNotForwardedAgain(t *testing.T) {
	const imsi = "001010123456781"
	smrpui := []byte{0x01, 0x00, 0xAB, 0xCD}
	transport := &replayTransport{smrpui: smrpui}
	s, ue, downlink := newMOReplayFixture(t, transport, imsi)

	if err := s.processUplinkSMS(ue, moTestCPData(t, 2, 0)); err != nil {
		t.Fatal(err)
	}
	completeMO(t, s, ue, imsi, 2)
	drain(downlink)

	// Late retransmission of the same CP-DATA after the transaction closed.
	if err := s.processUplinkSMS(ue, moTestCPData(t, 2, 0)); err != nil {
		t.Fatal(err)
	}
	completeMO(t, s, ue, imsi, 2)
	if n := transport.count(); n != 1 {
		t.Fatalf("MO-Forward requests = %d, want 1", n)
	}
	// The UE still gets a CP-ACK and an RP-ACK carrying the stored SM-RP-UI.
	msgs := drain(downlink)
	found := false
	for _, m := range msgs {
		if bytes.Contains(m, smrpui) {
			found = true
		}
	}
	if len(msgs) < 2 || !found {
		t.Fatalf("replayed transaction downlink: %d messages, stored SM-RP-UI present=%v", len(msgs), found)
	}
}

func TestMOSMSReplaySameMessageNewTransactionWhileInFlight(t *testing.T) {
	const imsi = "001010123456782"
	transport := &replayTransport{gate: make(chan struct{})}
	s, ue, _ := newMOReplayFixture(t, transport, imsi)

	if err := s.processUplinkSMS(ue, moTestCPData(t, 2, 0)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "first MO-Forward", func() bool { return transport.count() == 1 })
	// Resubmitted under another CP transaction while the first is in flight.
	if err := s.processUplinkSMS(ue, moTestCPData(t, 3, 0)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	close(transport.gate)
	completeMO(t, s, ue, imsi, 2)
	completeMO(t, s, ue, imsi, 3)
	if n := transport.count(); n != 1 {
		t.Fatalf("MO-Forward requests = %d, want 1", n)
	}
}

func TestMOSMSReplayFailedFirstCopyIsSentAgain(t *testing.T) {
	const imsi = "001010123456783"
	transport := &replayTransport{errs: []error{errors.New("SGd timeout")}}
	s, ue, _ := newMOReplayFixture(t, transport, imsi)

	if err := s.processUplinkSMS(ue, moTestCPData(t, 2, 0)); err != nil {
		t.Fatal(err)
	}
	completeMO(t, s, ue, imsi, 2) // RP-ERROR delivered, transaction closed
	if err := s.processUplinkSMS(ue, moTestCPData(t, 2, 0)); err != nil {
		t.Fatal(err)
	}
	completeMO(t, s, ue, imsi, 2)
	if n := transport.count(); n != 2 {
		t.Fatalf("MO-Forward requests = %d, want 2 (a failed message is retried)", n)
	}
}

func TestMOSMSReplayDifferentMessageOrSubscriberIsForwarded(t *testing.T) {
	transport := &replayTransport{}
	s, ue, _ := newMOReplayFixture(t, transport, "001010123456784")
	if err := s.processUplinkSMS(ue, moTestCPData(t, 2, 0)); err != nil {
		t.Fatal(err)
	}
	completeMO(t, s, ue, "001010123456784", 2)
	if err := s.processUplinkSMS(ue, moTestCPData(t, 2, 0x01)); err != nil { // other text
		t.Fatal(err)
	}
	completeMO(t, s, ue, "001010123456784", 2)

	// Same bytes from another subscriber.
	other := s.ueManager.Allocate()
	other.Lock()
	other.IMSI, other.ENBGlobalID, other.ENBS1APID = "001010123456785", "test-enb", 2
	other.SMSRegistrationState = uecontext.SMSRegistrationRegistered
	other.Unlock()
	s.ueManager.Register(other)
	if err := s.processUplinkSMS(other, moTestCPData(t, 2, 0)); err != nil {
		t.Fatal(err)
	}
	completeMO(t, s, other, "001010123456785", 2)
	if n := transport.count(); n != 3 {
		t.Fatalf("MO-Forward requests = %d, want 3", n)
	}
}

func TestMOReplayCacheExpiry(t *testing.T) {
	c := newMOReplayCache(time.Minute, 8)
	now := time.Unix(1_000_000, 0)
	c.now = func() time.Time { return now }
	key := moReplayKeyFor("001", []byte{1, 2, 3})
	entry, role := c.begin(key)
	if role != moReplayOwner {
		t.Fatalf("first role = %d, want owner", role)
	}
	c.complete(entry, &smsservice.MOResult{SMRPUI: []byte{9}}, nil)
	if _, role := c.begin(key); role != moReplayHit {
		t.Fatalf("role within TTL = %d, want hit", role)
	}
	now = now.Add(time.Minute)
	if _, role := c.begin(key); role != moReplayOwner {
		t.Fatalf("role after TTL = %d, want owner (forwarded again)", role)
	}
}

func TestMOReplayCacheFullEvictsOldestAndNeverRefuses(t *testing.T) {
	c := newMOReplayCache(time.Minute, 2)
	for i := byte(1); i <= 2; i++ {
		e, _ := c.begin(moReplayKeyFor("001", []byte{i}))
		c.complete(e, &smsservice.MOResult{}, nil)
	}
	// Full of delivered entries: the oldest makes room.
	if _, role := c.begin(moReplayKeyFor("001", []byte{3})); role != moReplayOwner {
		t.Fatalf("role when full = %d, want owner", role)
	}
	if _, role := c.begin(moReplayKeyFor("001", []byte{1})); role == moReplayHit {
		t.Fatal("oldest entry not evicted")
	}

	// Full of in-flight entries: forwarded without caching, never refused.
	inflight := newMOReplayCache(time.Minute, 2)
	inflight.begin(moReplayKeyFor("001", []byte{1}))
	inflight.begin(moReplayKeyFor("001", []byte{2}))
	if _, role := inflight.begin(moReplayKeyFor("001", []byte{3})); role != moReplayUncached {
		t.Fatalf("role when full of in-flight = %d, want uncached", role)
	}
	if n := inflight.len(); n != 2 {
		t.Fatalf("entries = %d, want 2", n)
	}
}

func TestMOReplayKeyHasNoIMSIBoundaryAmbiguity(t *testing.T) {
	if moReplayKeyFor("0010", []byte{1, 2}) == moReplayKeyFor("001", []byte{'0', 1, 2}) {
		t.Fatal("IMSI/RPDU boundary collision")
	}
}
