package uecontext

import (
	"time"

	"github.com/vectorcore/mme/internal/nas/emm"
)

// maxLocationAge is the highest AgeOfLocationInformation (TS 29.002 §17.7.8),
// in minutes. It means "at least" this old.
const maxLocationAge = 32767

// LastKnownLocation is a copy of the last location of a UE. A nil field is not
// known.
type LastKnownLocation struct {
	TAI  *emm.TAI
	ECGI *ECGI
	// AgeMinutes is the time since the last contact with the UE, 0 while it is
	// connected.
	AgeMinutes *uint32
}

// ECGI is an E-UTRAN CGI, with the PLMN in NAS coding.
type ECGI struct {
	PLMN [3]byte
	ECI  uint32 // 28 bits
}

// LastKnownLocationLocked returns the location of ue at the time now. The
// caller holds the lock.
func (ue *Context) LastKnownLocationLocked(now time.Time) LastKnownLocation {
	var loc LastKnownLocation
	if ue.TAI != nil && ue.TAI.PLMN != ([3]byte{}) {
		tai := *ue.TAI
		loc.TAI = &tai
	}
	if ue.ECGIPLMN != ([3]byte{}) {
		loc.ECGI = &ECGI{PLMN: ue.ECGIPLMN, ECI: ue.ECGIECI}
	}
	switch {
	case ue.ECMState == emm.ECMConnected:
		loc.AgeMinutes = new(uint32)
	case !ue.LastReachabilityRefresh.IsZero():
		age := uint32(min(max(now.Sub(ue.LastReachabilityRefresh)/time.Minute, 0), maxLocationAge))
		loc.AgeMinutes = &age
	}
	return loc
}
