package uecontext

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/vectorcore/mme/internal/nas/emm"
)

func newTestAllocator(t *testing.T) *GUTIAllocator {
	t.Helper()
	a, err := NewGUTIAllocator("001", "01", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TS 23.003 §2.4: an M-TMSI with all bits 1 shall not be allocated.
func TestAllocateSkipsInvalidMTMSI(t *testing.T) {
	a := newTestAllocator(t)
	a.next.Store(0xFFFFFFFD)
	for _, want := range []uint32{0xFFFFFFFE, 1, 2} {
		if got := a.Allocate().MTMSI; got != want {
			t.Fatalf("M-TMSI = %#x, want %#x", got, want)
		}
	}
}

func TestAllocateUniqueSkipsInvalidRandomMTMSI(t *testing.T) {
	for _, b := range []byte{0x00, 0xFF} {
		a := newTestAllocator(t)
		orig := rand.Reader
		rand.Reader = bytes.NewReader(bytes.Repeat([]byte{b}, 4))
		g, err := a.AllocateUnique(func(*emm.GUTI) bool { return false })
		rand.Reader = orig
		if err != nil {
			t.Fatal(err)
		}
		if g.MTMSI == 0 || g.MTMSI == 0xFFFFFFFF {
			t.Errorf("random bytes %#x: M-TMSI = %#x", b, g.MTMSI)
		}
	}
}
