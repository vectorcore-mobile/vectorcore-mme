package s1ap

import (
	"net"
	"testing"

	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// TS 23.401 §5.3.1.1: the requested single-family PDN type is used when it
// or IPv4v6 is subscribed.
func TestSelectedPDNTypeForRequestIPv4v6Subscription(t *testing.T) {
	for _, tc := range []struct {
		requested, want uint8
	}{
		{esm.PDNTypeIPv4, esm.PDNTypeIPv4},
		{esm.PDNTypeIPv6, esm.PDNTypeIPv6},
		{esm.PDNTypeIPv4v6, esm.PDNTypeIPv4v6},
		{0, esm.PDNTypeIPv4v6},
	} {
		if got := selectedPDNTypeForRequest(2, esm.PDNTypeIPv4v6, tc.requested); got != tc.want {
			t.Errorf("IPv4v6 subscribed, requested %d: got %d, want %d", tc.requested, got, tc.want)
		}
	}
}

func TestNASPDNAddressFromPAA(t *testing.T) {
	v4 := net.ParseIP("100.64.0.10").To4()
	v6 := net.ParseIP("2001:db8::1")
	for _, tc := range []struct {
		name    string
		network uint8
		v4, v6  net.IP
		want    uint8
	}{
		{"IPv4", esm.PDNTypeIPv4, v4, nil, esm.PDNTypeIPv4},
		{"IPv6", esm.PDNTypeIPv6, nil, v6, esm.PDNTypeIPv6},
		{"IPv4v6", esm.PDNTypeIPv4v6, v4, v6, esm.PDNTypeIPv4v6},
		{"IPv4v6 type with only IPv4", esm.PDNTypeIPv4v6, v4, nil, esm.PDNTypeIPv4},
		{"no PAA type, both addresses", 0, v4, v6, esm.PDNTypeIPv4v6},
		{"nothing", 0, nil, nil, esm.PDNTypeIPv4},
	} {
		if got := nasPDNAddress(tc.network, tc.v4, tc.v6).PDNType; got != tc.want {
			t.Errorf("%s: PDN type got %d, want %d", tc.name, got, tc.want)
		}
	}
}

// The attach CSR uses the UE-requested PDN type within the subscription: an
// IPv4 request on an IPv4v6 subscription asks for IPv4 (no DAF), no request
// asks for IPv4v6.
func TestAttachCSRPDNTypeFromUERequest(t *testing.T) {
	for _, tc := range []struct {
		name      string
		requested uint8
		want      uint8
	}{
		{"UE requests IPv4", esm.PDNTypeIPv4, gtpv2.PDNTypeIPv4},
		{"UE requests IPv4v6", esm.PDNTypeIPv4v6, gtpv2.PDNTypeIPv4v6},
		{"no PDN type", 0, gtpv2.PDNTypeIPv4v6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &capturingCSRS11{}
			srv := newTestServer(mock)
			const remoteAddr = "10.0.0.51:36412"
			_ = registerTestENBWithChan(srv, remoteAddr)
			ue := allocateTestUE(srv, remoteAddr, 0, false)
			ue.Lock()
			ue.AttachStep = uecontext.AttachStepWaitingULA
			ue.PDNRequestPTI = 2
			ue.PDNRequestType = esm.RequestTypeInitial
			ue.PDNRequestPDNType = tc.requested
			mmeUEID := ue.MMEUES1APID
			ue.Unlock()

			profile := &gateway.SubscriberProfile{
				DefaultContextID: 1,
				APNs: map[string]gateway.APNConfiguration{
					"internet": {ContextIdentifier: 1, ServiceSelection: "internet",
						PDNType: gtpv2.PDNTypeIPv4v6, PDNTypePolicy: 2,
						QCI: 9, ARPPriority: 8, APNAMBRDown: 512, APNAMBRUp: 384},
				},
				UEAMBRDown: 256,
				UEAMBRUp:   1024,
			}
			srv.HandleULAResultWithSubscriberProfile(mmeUEID, "15551234567", profile, nil)
			if len(mock.csrCalls) != 1 {
				t.Fatalf("CSR calls got %d, want 1", len(mock.csrCalls))
			}
			if got := mock.csrCalls[0].PDNType; got != tc.want {
				t.Fatalf("CSR PDN type got %d, want %d", got, tc.want)
			}
		})
	}
}
