package uecontext

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/nas/emm"
)

func TestFrozenGUTIIsReserved(t *testing.T) {
	m := NewManager()
	guti := func(mtmsi uint32) *emm.GUTI { return &emm.GUTI{MMEGI: 1, MMEC: 1, MTMSI: mtmsi} }
	ue := m.Allocate()
	ue.GUTI = guti(1)
	m.Register(ue)
	m.FreezeGUTI(guti(2), time.Hour)
	for mtmsi, want := range map[uint32]bool{1: true, 2: true, 3: false} {
		if got := m.GUTIReserved(guti(mtmsi)); got != want {
			t.Errorf("M-TMSI %d reserved: %v, want %v", mtmsi, got, want)
		}
	}
}

func TestFrozenGUTIExpires(t *testing.T) {
	var f frozenGUTIs
	t0 := time.Now()
	f.add("a", t0, time.Hour)
	f.add("b", t0, time.Hour)
	f.add("a", t0.Add(30*time.Minute), time.Hour) // purged again
	at := func(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }
	for _, tc := range []struct {
		key  string
		min  int
		want bool
	}{{"b", 59, true}, {"b", 60, false}, {"a", 89, true}, {"a", 90, false}} {
		if got := f.has(tc.key, at(tc.min)); got != tc.want {
			t.Errorf("%s after %d min: %v, want %v", tc.key, tc.min, got, tc.want)
		}
	}
	f.add("c", at(70), time.Hour) // removes the expired ones
	if !f.has("a", at(70)) {
		t.Error("a removed although frozen again")
	}
	f.add("d", at(100), time.Hour)
	if len(f.until) != 2 || len(f.order) != 2 {
		t.Errorf("%d and %d entries kept, want 2", len(f.until), len(f.order))
	}
}
