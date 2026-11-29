// Replay-cache design (hash of IMSI + RP-DATA, 120 s TTL) adapted from the
// Lodestar Networks fork of VectorCore MME (Apache-2.0).

package s1ap

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/metrics"
	smsservice "github.com/vectorcore/mme/internal/sms"
)

// MO SMS replay protection. A UE may deliver an identical RP-DATA again after
// its first transaction completed: a CP-DATA retransmission that arrives
// late, or a resubmission after a lost RP-ACK. The open-transaction check
// (pendingMOSMS) no longer sees it, so without this cache a second
// MO-Forward-Short-Message-Request would reach the SMS-SC. Recently delivered
// messages are remembered by a hash of IMSI and RP-DATA; a repeat gets the
// stored acknowledgement instead of a second OFR.
const (
	moReplayTTL      = 120 * time.Second
	moReplayCapacity = 4096
)

var errMOReplayFirstCopyFailed = errors.New("sms: first copy of a duplicate MO SMS failed")

type moReplayKey [32]byte

func moReplayKeyFor(imsi string, rpdu []byte) moReplayKey {
	h := sha256.New()
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(imsi)))
	h.Write(n[:]) // length prefix: no IMSI/RPDU boundary ambiguity
	h.Write([]byte(imsi))
	h.Write(rpdu)
	var k moReplayKey
	copy(k[:], h.Sum(nil))
	return k
}

// moReplayEntry holds only the hash and the SMS-SC acknowledgement, never
// the message itself.
type moReplayEntry struct {
	key       moReplayKey
	done      chan struct{} // closed when the first copy has an outcome
	delivered bool
	smrpui    []byte
	expires   time.Time
	elem      *list.Element // position in the delivered list (eviction order)
}

type moReplayCache struct {
	mu       sync.Mutex
	ttl      time.Duration
	capacity int
	now      func() time.Time
	entries  map[moReplayKey]*moReplayEntry
	order    *list.List // delivered entries, oldest first
}

func newMOReplayCache(ttl time.Duration, capacity int) *moReplayCache {
	return &moReplayCache{ttl: ttl, capacity: capacity, now: time.Now,
		entries: make(map[moReplayKey]*moReplayEntry), order: list.New()}
}

type moReplayRole int

const (
	moReplayOwner    moReplayRole = iota // send the OFR, then complete()
	moReplayWaiter                       // same message in flight: wait on entry.done
	moReplayHit                          // delivered recently: reuse entry.smrpui
	moReplayUncached                     // cache full of in-flight messages: send without caching
)

// begin classifies a message. A full cache drops its oldest delivered entry;
// it never refuses a message.
func (c *moReplayCache) begin(key moReplayKey) (*moReplayEntry, moReplayRole) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for e := c.order.Front(); e != nil; {
		next := e.Next()
		if entry := e.Value.(*moReplayEntry); !entry.expires.After(now) {
			c.removeLocked(entry)
		} else {
			break // ordered by expiry
		}
		e = next
	}
	if entry, ok := c.entries[key]; ok {
		if entry.delivered {
			return entry, moReplayHit
		}
		return entry, moReplayWaiter
	}
	if len(c.entries) >= c.capacity {
		oldest := c.order.Front()
		if oldest == nil {
			return nil, moReplayUncached
		}
		c.removeLocked(oldest.Value.(*moReplayEntry))
	}
	entry := &moReplayEntry{key: key, done: make(chan struct{})}
	c.entries[key] = entry
	return entry, moReplayOwner
}

// complete records the first copy's outcome. Only a delivered message is
// remembered; after a failure the next copy is sent again.
func (c *moReplayCache) complete(entry *moReplayEntry, result *smsservice.MOResult, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil && result != nil {
		entry.delivered = true
		entry.smrpui = append([]byte(nil), result.SMRPUI...)
		entry.expires = c.now().Add(c.ttl)
		entry.elem = c.order.PushBack(entry)
	} else if c.entries[entry.key] == entry {
		delete(c.entries, entry.key)
	}
	close(entry.done)
}

func (c *moReplayCache) removeLocked(entry *moReplayEntry) {
	if entry.elem != nil {
		c.order.Remove(entry.elem)
		entry.elem = nil
	}
	if c.entries[entry.key] == entry {
		delete(c.entries, entry.key)
	}
}

func (c *moReplayCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (s *Server) moReplay() *moReplayCache {
	s.moReplayOnce.Do(func() {
		if s.moReplayCache == nil {
			s.moReplayCache = newMOReplayCache(moReplayTTL, moReplayCapacity)
		}
	})
	return s.moReplayCache
}

// handleMOWithReplay forwards an MO RP-DATA to the SMS-SC unless the same
// message from the same subscriber was delivered within moReplayTTL or is
// being forwarded right now.
func (s *Server) handleMOWithReplay(ctx context.Context, imsi, msisdn string, rpdu []byte, log *zap.Logger) (*smsservice.MOResult, error) {
	cache := s.moReplay()
	entry, role := cache.begin(moReplayKeyFor(imsi, rpdu))
	switch role {
	case moReplayHit:
		metrics.SMSDuplicateMessagesTotal.WithLabelValues("mo_replay").Inc()
		log.Info("sms: duplicate MO SMS answered from the recent-delivery cache; not forwarded again")
		return &smsservice.MOResult{SMRPUI: append([]byte(nil), entry.smrpui...)}, nil
	case moReplayWaiter:
		metrics.SMSDuplicateMessagesTotal.WithLabelValues("mo_replay").Inc()
		log.Info("sms: duplicate MO SMS while the first copy is in flight; waiting for its outcome")
		select {
		case <-entry.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		cache.mu.Lock()
		delivered, smrpui := entry.delivered, append([]byte(nil), entry.smrpui...)
		cache.mu.Unlock()
		if !delivered {
			return nil, errMOReplayFirstCopyFailed
		}
		return &smsservice.MOResult{SMRPUI: smrpui}, nil
	case moReplayUncached:
		log.Warn("sms: MO replay cache full of in-flight messages; forwarding without replay protection")
		return s.sms.HandleMO(ctx, imsi, msisdn, rpdu)
	}
	result, err := s.sms.HandleMO(ctx, imsi, msisdn, rpdu)
	cache.complete(entry, result, err)
	return result, err
}
