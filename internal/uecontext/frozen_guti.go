package uecontext

import (
	"sync"
	"time"

	"github.com/vectorcore/mme/internal/nas/emm"
)

// frozenGUTIs holds GUTIs that must not be allocated for some time after their
// UE was purged (TS 29.272 §5.2.1.3.2 "freeze M-TMSI"). An MME restart clears
// it.
type frozenGUTIs struct {
	mu    sync.Mutex
	until map[string]time.Time
	order []frozenGUTI // oldest first
}

type frozenGUTI struct {
	guti  string
	until time.Time
}

// FreezeGUTI blocks the M-TMSI of guti for new allocations during d.
func (m *Manager) FreezeGUTI(guti *emm.GUTI, d time.Duration) {
	m.frozen.add(SerialiseGUTI(guti), time.Now(), d)
}

// GUTIReserved reports whether guti must not be allocated: it belongs to a UE,
// or it is frozen.
func (m *Manager) GUTIReserved(guti *emm.GUTI) bool {
	key := SerialiseGUTI(guti)
	if _, ok := m.byGUTI.Load(key); ok {
		return true
	}
	return m.frozen.has(key, time.Now())
}

func (f *frozenGUTIs) add(key string, now time.Time, d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// d is the same for all, so the oldest entries expire first.
	for len(f.order) > 0 && !f.order[0].until.After(now) {
		if old := f.order[0]; f.until[old.guti].Equal(old.until) { // not frozen again since
			delete(f.until, old.guti)
		}
		f.order = f.order[1:]
	}
	if f.until == nil {
		f.until = make(map[string]time.Time)
	}
	until := now.Add(d)
	f.until[key] = until
	f.order = append(f.order, frozenGUTI{key, until})
}

func (f *frozenGUTIs) has(key string, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.until[key].After(now)
}
