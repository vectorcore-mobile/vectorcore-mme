package s6a

import (
	"encoding/hex"
	"testing"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// The octets are worked out by hand from RFC 6733 §4.1 (V bit 0x80, no M bit)
// and TS 29.272 §7.3.111 to §7.3.126, for MCC 001, MNC 01, TAC 0x1234, ECI
// 0xABCDEF1 and 5 minutes.
func TestBuildPURLocation(t *testing.T) {
	const (
		v    = "000028af"
		ecgi = "00000642" + "80000013" + v + "00f1100abcdef1" + "00"
		tai  = "00000643" + "80000011" + v + "00f1101234" + "000000"
		age  = "0000064b" + "80000010" + v + "00000005"
	)
	plmn := [3]byte{0x00, 0xF1, 0x10}
	five := uint32(5)
	cellLoc := &uecontext.ECGI{PLMN: plmn, ECI: 0xABCDEF1}
	taiLoc := &emm.TAI{PLMN: plmn, TAC: 0x1234}
	h := NewHandlers(config.S6aConfig{SendPUROnDetach: true}, testDiameterConfig(), uecontext.NewManager(), nil, zap.NewNop())

	for _, tc := range []struct {
		name string
		loc  uecontext.LastKnownLocation
		want string
	}{
		{"all", uecontext.LastKnownLocation{TAI: taiLoc, ECGI: cellLoc, AgeMinutes: &five},
			"000005d8" + "80000050" + v + "00000640" + "80000044" + v + ecgi + tai + age},
		{"no cell", uecontext.LastKnownLocation{TAI: taiLoc, AgeMinutes: &five},
			"000005d8" + "8000003c" + v + "00000640" + "80000030" + v + tai + age},
		{"cell only", uecontext.LastKnownLocation{ECGI: cellLoc},
			"000005d8" + "8000002c" + v + "00000640" + "80000020" + v + ecgi},
		{"age only", uecontext.LastKnownLocation{AgeMinutes: &five}, ""},
		{"none", uecontext.LastKnownLocation{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			msg := h.buildPUR("001010123456789", "hss.remote.net", "remote.net", tc.loc)
			if a := findAVP(msg, avpEPSLocationInformation); a != nil {
				b, err := a.Serialize()
				if err != nil {
					t.Fatal(err)
				}
				got = hex.EncodeToString(b)
			}
			if got != tc.want {
				t.Errorf("EPS-Location-Information\n got %s\nwant %s", got, tc.want)
			}
		})
	}
}
