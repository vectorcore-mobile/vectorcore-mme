package uecontext

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/nas/emm"
)

func TestLastKnownLocationAge(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		ecm     emm.ECMState
		refresh time.Time
		want    int64 // -1: not known
	}{
		{"connected", emm.ECMConnected, now.Add(-time.Hour), 0},
		{"idle", emm.ECMIdle, now.Add(-90*time.Minute - 59*time.Second), 90},
		{"idle, never seen", emm.ECMIdle, time.Time{}, -1},
		{"idle, clock went back", emm.ECMIdle, now.Add(time.Hour), 0},
		{"idle, over the maximum", emm.ECMIdle, now.Add(-40000 * time.Minute), 32767},
	} {
		ue := &Context{ECMState: tc.ecm, LastReachabilityRefresh: tc.refresh}
		got := int64(-1)
		if age := ue.LastKnownLocationLocked(now).AgeMinutes; age != nil {
			got = int64(*age)
		}
		if got != tc.want {
			t.Errorf("%s: age = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestLastKnownLocationIsACopyOfWhatIsKnown(t *testing.T) {
	ue := &Context{}
	if loc := ue.LastKnownLocationLocked(time.Now()); loc.TAI != nil || loc.ECGI != nil {
		t.Errorf("unknown location = %+v", loc)
	}
	ue.TAI = &emm.TAI{} // PLMN could not be encoded
	if loc := ue.LastKnownLocationLocked(time.Now()); loc.TAI != nil {
		t.Errorf("TAI without PLMN = %+v", loc.TAI)
	}
	plmn := [3]byte{0x13, 0x51, 0x34}
	ue.TAI, ue.ECGIPLMN, ue.ECGIECI = &emm.TAI{PLMN: plmn, TAC: 7}, plmn, 0xABCDEF1
	loc := ue.LastKnownLocationLocked(time.Now())
	ue.TAI.TAC, ue.ECGIECI = 8, 1
	if loc.TAI == nil || loc.TAI.TAC != 7 || loc.ECGI == nil || *loc.ECGI != (ECGI{plmn, 0xABCDEF1}) {
		t.Errorf("location = %+v %+v", loc.TAI, loc.ECGI)
	}
}
