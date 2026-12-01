package esm

import (
	"bytes"
	"net"
	"testing"
)

// pdnAddressIE returns the PDN Address IE (length + value) of an Activate
// Default EPS Bearer Context Request built with QCI 9 and APN "ims".
func pdnAddressIE(t *testing.T, addr PDNAddress) []byte {
	t.Helper()
	msg := EncodeActivateDefaultEPSBearerContextRequest(1, "ims", 5, addr, 9, 0, 0, 0, nil, ActivateDefaultBearerOptionalIEs{})
	// header (3) + EPS QoS (2) + APN (1 + 4)
	off := 3 + 2 + 1 + 4
	if len(msg) <= off {
		t.Fatalf("message too short: % x", msg)
	}
	n := int(msg[off])
	return msg[off : off+1+n]
}

// TS 24.301 §9.9.4.9: IPv4 → 4 octets, IPv6 → 8-octet interface
// identifier, IPv4v6 → interface identifier then IPv4.
func TestActivateDefaultBearerPDNAddressPerPDNType(t *testing.T) {
	v4 := net.ParseIP("100.64.0.10")
	v6 := net.ParseIP("2001:db8:1:2:1122:3344:5566:7788")
	iid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	for _, tc := range []struct {
		name string
		addr PDNAddress
		want []byte
	}{
		{"IPv4", PDNAddress{PDNType: PDNTypeIPv4, IPv4: v4}, []byte{5, 1, 100, 64, 0, 10}},
		{"IPv6", PDNAddress{PDNType: PDNTypeIPv6, IPv6: v6}, append([]byte{9, 2}, iid...)},
		{"IPv4v6", PDNAddress{PDNType: PDNTypeIPv4v6, IPv4: v4, IPv6: v6}, append(append([]byte{13, 3}, iid...), 100, 64, 0, 10)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pdnAddressIE(t, tc.addr); !bytes.Equal(got, tc.want) {
				t.Fatalf("PDN Address got % x, want % x", got, tc.want)
			}
		})
	}
}

func TestIPv4AcceptEncoderUnchanged(t *testing.T) {
	ip := net.ParseIP("10.45.0.2")
	old := EncodePDNConnectivityAcceptWithQoSAndCause(1, "ims", 5, ip, 9, 0, 0, 0, nil)
	viaNew := EncodeActivateDefaultEPSBearerContextRequest(1, "ims", 5, PDNAddress{PDNType: PDNTypeIPv4, IPv4: ip}, 9, 0, 0, 0, nil, ActivateDefaultBearerOptionalIEs{})
	if !bytes.Equal(old, viaNew) {
		t.Fatalf("IPv4 encodings differ:\n% x\n% x", old, viaNew)
	}
}
