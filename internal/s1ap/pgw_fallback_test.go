package s1ap

import (
	"net"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	nas "github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
)

const (
	fallbackHSSPGW    = "10.90.250.92"
	fallbackStaticPGW = "10.90.250.99"
)

// preferS6ASelector uses the HSS PGW first (prefer_s6a_static) and falls
// back to the static pgw_address.
func preferS6ASelector(staticPGW string) *gateway.Selector {
	return gateway.NewSelector(config.Config{
		NF: config.NFConfig{MCC: "311", MNC: "435"},
		GatewaySelection: config.GatewaySelectionConfig{
			SGW: config.GatewaySelectionSGWConfig{SGWAddress: "10.90.250.59:2123"},
			PGW: config.GatewaySelectionPGWConfig{PGWAddress: staticPGW + ":2123", PreferS6AStatic: true},
		},
	}, zap.NewNop())
}

func allocationType(v int32) *int32 { return &v }

// startStandaloneIMSPDN sends an initial PDN Connectivity Request for "ims"
// whose APN configuration carries the HSS PGW with the given allocation type.
func startStandaloneIMSPDN(t *testing.T, srv *Server, alloc *int32) (*uecontext.Context, <-chan []byte) {
	t.Helper()
	const remoteAddr = "10.0.0.41:36412"
	ch := setupSendCapture(srv, remoteAddr)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435300070599"
	ue.ENBGlobalID = remoteAddr
	ue.ENBS1APID = 241
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	ue.ECMState = emm.ECMConnected
	ue.SubscriberAPNs = []string{"ims"}
	ue.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
		"ims": {ServiceSelection: "ims", PDNType: gtpv2.PDNTypeIPv4, QCI: 5, ARPPriority: 1,
			APNAMBRUp: 100_000, APNAMBRDown: 100_000,
			MIPHomeAgentAddresses: []net.IP{net.ParseIP(fallbackHSSPGW)}, PDNGWAllocationType: alloc},
	}
	ue.Unlock()
	result := &nas.DecodeResult{Plain: []byte{
		0x02, 0x04, esm.MsgPDNConnectivityRequest, 0x10 | esm.RequestTypeInitial,
		0x28, 0x04, 0x03, 'i', 'm', 's',
	}}
	if err := srv.processESM(ue, result, zap.NewNop()); err != nil {
		t.Fatalf("processESM: %v", err)
	}
	return ue, ch
}

// TS 23.401 §4.3.8.1: a dynamically allocated HSS PGW may be replaced by a
// newly selected PGW for an initial request; a static one (STATIC or no
// PDN-GW-Allocation-Type) may not.
func TestStandalonePDNDynamicHSSPGWFallback(t *testing.T) {
	for _, tc := range []struct {
		name      string
		alloc     *int32
		cause     uint8
		wantRetry bool
	}{
		{"dynamic, system failure", allocationType(gateway.PDNGWAllocationDynamic), gtpv2.CauseSystemFailure, true},
		{"dynamic, remote peer not responding", allocationType(gateway.PDNGWAllocationDynamic), gtpv2.CauseRemotePeerNotResponding, true},
		{"dynamic, no resources", allocationType(gateway.PDNGWAllocationDynamic), gtpv2.CauseNoResourcesAvailable, true},
		{"dynamic, subscription cause not retried", allocationType(gateway.PDNGWAllocationDynamic), gtpv2.CauseRequestRejected, false},
		{"static", allocationType(gateway.PDNGWAllocationStatic), gtpv2.CauseSystemFailure, false},
		{"allocation type absent = static", nil, gtpv2.CauseSystemFailure, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &capturingCSRS11{}
			srv := newTAUTestServer()
			srv.s11 = mock
			srv.gatewaySel = preferS6ASelector(fallbackStaticPGW)
			ue, ch := startStandaloneIMSPDN(t, srv, tc.alloc)
			if len(mock.csrCalls) != 1 || mock.csrCalls[0].PGWIP.String() != fallbackHSSPGW {
				t.Fatalf("first CSR calls %d, want 1 to the HSS PGW", len(mock.csrCalls))
			}
			ue.Lock()
			mmeUEID := ue.MMEUES1APID
			ue.Unlock()

			srv.HandleCSRResult(mmeUEID, &gtpv2.CreateSessionResponse{Cause: tc.cause}, nil)

			if !tc.wantRetry {
				if len(mock.csrCalls) != 1 {
					t.Fatalf("CSR calls got %d, want no retry", len(mock.csrCalls))
				}
				expectESMReject(t, ch)
				return
			}
			if len(mock.csrCalls) != 2 {
				t.Fatalf("CSR calls got %d, want a retry", len(mock.csrCalls))
			}
			retry, first := mock.csrCalls[1], mock.csrCalls[0]
			if retry.PGWIP.String() != fallbackStaticPGW {
				t.Fatalf("retry PGW got %s, want %s", retry.PGWIP, fallbackStaticPGW)
			}
			if retry.DefaultEBI != first.DefaultEBI || retry.LocalS11TEID != first.LocalS11TEID || retry.SGWAddress != first.SGWAddress || retry.HandoverIndication {
				t.Fatalf("retry CSR differs beyond the PGW: %+v vs %+v", retry, first)
			}
			ue.Lock()
			pdn := ue.PendingPDN
			ue.Unlock()
			if pdn == nil || pdn.SelectedPGW.String() != fallbackStaticPGW || pdn.PGWFromHSS || pdn.PGWSelectionSource != gateway.SourceStaticYAML {
				t.Fatalf("PendingPDN after retry: %+v", pdn)
			}

			// The retried CSR fails too: no third attempt, the request is rejected.
			srv.HandleCSRResult(mmeUEID, &gtpv2.CreateSessionResponse{Cause: gtpv2.CauseSystemFailure}, nil)
			if len(mock.csrCalls) != 2 {
				t.Fatalf("CSR calls got %d after the retry failed, want 2", len(mock.csrCalls))
			}
			expectESMReject(t, ch)
			if _, armed := srv.pgwFallbacks.Load(mmeUEID); armed {
				t.Fatal("fallback still armed")
			}
		})
	}
}

func TestStandalonePDNDynamicHSSPGWNoRetryOnTimeoutOrSamePGW(t *testing.T) {
	t.Run("S-GW timeout", func(t *testing.T) {
		mock := &capturingCSRS11{}
		srv := newTAUTestServer()
		srv.s11 = mock
		srv.gatewaySel = preferS6ASelector(fallbackStaticPGW)
		ue, ch := startStandaloneIMSPDN(t, srv, allocationType(gateway.PDNGWAllocationDynamic))
		mmeUEID := ue.MMEUES1APID
		srv.HandleCSRResult(mmeUEID, nil, gtpv2.ErrRequestTimeout)
		if len(mock.csrCalls) != 1 {
			t.Fatalf("CSR calls got %d, want no retry", len(mock.csrCalls))
		}
		expectESMReject(t, ch)
		if _, armed := srv.pgwFallbacks.Load(mmeUEID); armed {
			t.Fatal("fallback still armed")
		}
	})
	t.Run("normal selection gives the same PGW", func(t *testing.T) {
		mock := &capturingCSRS11{}
		srv := newTAUTestServer()
		srv.s11 = mock
		srv.gatewaySel = preferS6ASelector(fallbackHSSPGW)
		ue, ch := startStandaloneIMSPDN(t, srv, allocationType(gateway.PDNGWAllocationDynamic))
		srv.HandleCSRResult(ue.MMEUES1APID, &gtpv2.CreateSessionResponse{Cause: gtpv2.CauseSystemFailure}, nil)
		if len(mock.csrCalls) != 1 {
			t.Fatalf("CSR calls got %d, want no retry", len(mock.csrCalls))
		}
		expectESMReject(t, ch)
	})
}

func expectESMReject(t *testing.T, ch <-chan []byte) {
	t.Helper()
	select {
	case raw := <-ch:
		plain := decodeDownlinkNASFromRawPDU(t, raw)[6:]
		if plain[2] != esm.MsgPDNConnectivityReject {
			t.Fatalf("NAS got ESM type %#x, want PDN Connectivity Reject", plain[2])
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no PDN Connectivity Reject sent")
	}
}

func TestAttachDynamicHSSPGWFallback(t *testing.T) {
	mock := &capturingCSRS11{}
	srv := newTestServer(mock)
	srv.gatewaySel = preferS6ASelector(fallbackStaticPGW)
	const remoteAddr = "10.0.0.42:36412"
	_ = registerTestENBWithChan(srv, remoteAddr)
	ue := allocateTestUE(srv, remoteAddr, 0, false)
	ue.Lock()
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.PDNRequestPTI = 2
	ue.PDNRequestType = esm.RequestTypeInitial
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()

	profile := &gateway.SubscriberProfile{
		DefaultContextID: 1,
		APNs: map[string]gateway.APNConfiguration{
			"internet": {ContextIdentifier: 1, ServiceSelection: "internet", PDNType: gtpv2.PDNTypeIPv4,
				QCI: 9, ARPPriority: 8, APNAMBRDown: 512, APNAMBRUp: 384,
				MIPHomeAgentAddresses: []net.IP{net.ParseIP(fallbackHSSPGW)},
				PDNGWAllocationType:   allocationType(gateway.PDNGWAllocationDynamic)},
		},
		UEAMBRDown: 256,
		UEAMBRUp:   1024,
	}
	srv.HandleULAResultWithSubscriberProfile(mmeUEID, "15551234567", profile, nil)
	if len(mock.csrCalls) != 1 || mock.csrCalls[0].PGWIP.String() != fallbackHSSPGW {
		t.Fatalf("attach CSR calls %d, want 1 to the HSS PGW", len(mock.csrCalls))
	}
	ue.Lock()
	fromHSS := ue.AttachPGWFromHSS
	ue.Unlock()
	if !fromHSS {
		t.Fatal("AttachPGWFromHSS not set for the HSS PGW")
	}

	srv.HandleCSRResult(mmeUEID, &gtpv2.CreateSessionResponse{Cause: gtpv2.CauseRemotePeerNotResponding}, nil)

	if len(mock.csrCalls) != 2 || mock.csrCalls[1].PGWIP.String() != fallbackStaticPGW {
		t.Fatalf("attach CSR calls %d, want a retry to %s", len(mock.csrCalls), fallbackStaticPGW)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.AttachSelectedPGW.String() != fallbackStaticPGW || ue.AttachPGWFromHSS {
		t.Fatalf("attach PGW after retry: %s fromHSS=%t host=%q", ue.AttachSelectedPGW, ue.AttachPGWFromHSS, ue.AttachSelectedPGWHost)
	}
	if ue.AttachStep != uecontext.AttachStepWaitingCSRsp {
		t.Fatalf("attach step %d, want still waiting for the CSR response", ue.AttachStep)
	}
}
