package s1ap

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/diameter/s6a"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/plmn"
	"github.com/vectorcore/mme/internal/roaming"
	"github.com/vectorcore/mme/internal/uecontext"
)

// The S6a handlers are what main wires into the server.
var _ pgwIdentityS6aClient = (*s6a.Handlers)(nil)

type pgwIdentityCall struct {
	dest roaming.S6aRequest
	id   s6a.PGWIdentity
}

type fakePGWIdentityS6a struct {
	NoopS6aClient
	calls chan pgwIdentityCall
	code  uint32
}

func (f *fakePGWIdentityS6a) SendNotifyPGWIdentity(_ context.Context, dest roaming.S6aRequest, id s6a.PGWIdentity) (uint32, error) {
	f.calls <- pgwIdentityCall{dest: dest, id: id}
	return f.code, nil
}

func TestPGWIdentityNotifySkipReason(t *testing.T) {
	pgw := net.ParseIP("10.90.250.92")
	for _, tc := range []struct {
		name        string
		pdn         uecontext.PDNContext
		restriction gateway.AccessRestrictionData
		want        string
	}{
		{"MME-selected PGW, initial", uecontext.PDNContext{RequestType: esm.RequestTypeInitial, SelectedPGW: pgw}, 0, ""},
		{"host only", uecontext.PDNContext{RequestType: esm.RequestTypeInitial, SelectedPGWHost: "pgw.example"}, 0, ""},
		{"handover", uecontext.PDNContext{RequestType: esm.RequestTypeHandover, SelectedPGW: pgw}, 0, "handover"},
		{"HO to non-3GPP not allowed", uecontext.PDNContext{RequestType: esm.RequestTypeInitial, SelectedPGW: pgw}, gateway.AccessRestrictHOToNon3GPP, "ho_to_non3gpp_not_allowed"},
		{"PGW from HSS", uecontext.PDNContext{RequestType: esm.RequestTypeInitial, SelectedPGW: pgw, PGWFromHSS: true}, 0, "pgw_from_hss"},
		{"already notified", uecontext.PDNContext{RequestType: esm.RequestTypeInitial, SelectedPGW: pgw, PGWIdentityNotified: true}, 0, "already_notified"},
		{"no PGW identity", uecontext.PDNContext{RequestType: esm.RequestTypeInitial}, 0, "no_pgw_identity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pgwIdentityNotifySkipReason(&tc.pdn, tc.restriction); got != tc.want {
				t.Fatalf("skip reason = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPGWRealmAndVisitedNetworkIdentifier(t *testing.T) {
	if got := pgwRealmFromHost("topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org."); got != "epc.mnc435.mcc311.3gppnetwork.org" {
		t.Fatalf("realm = %q", got)
	}
	if got := pgwRealmFromHost("pgw1.lab.example"); got != "lab.example" {
		t.Fatalf("realm = %q", got)
	}
	if got := visitedNetworkIdentifier(plmn.PLMN{MCC: "001", MNC: "01"}); got != "mnc001.mcc001.3gppnetwork.org" {
		t.Fatalf("VNI = %q", got)
	}
	if got := visitedNetworkIdentifier(plmn.PLMN{MCC: "311", MNC: "435"}); got != "mnc435.mcc311.3gppnetwork.org" {
		t.Fatalf("VNI = %q", got)
	}
}

func pgwNotifyTestUE(srv *Server, requestType uint8, pgwFromHSS bool) *uecontext.Context {
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435300070599"
	ue.EMMState = emm.StateRegistered
	ue.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
		"ims": {ServiceSelection: "ims", ContextIdentifier: 2},
	}
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {
			APN:              "ims",
			RequestType:      requestType,
			DefaultEBI:       6,
			SelectedPGW:      net.ParseIP("10.90.250.92"),
			PGWFromHSS:       pgwFromHSS,
			NASAccepted:      true,
			ERABEstablished:  true,
			ModifyBearerSent: true,
			State:            "modify-bearer-pending",
		},
	}
	ue.Unlock()
	return ue
}

func awaitPGWIdentityCall(t *testing.T, calls chan pgwIdentityCall) pgwIdentityCall {
	t.Helper()
	select {
	case c := <-calls:
		return c
	case <-time.After(time.Second):
		t.Fatal("no Notify-Request with the PDN GW identity")
		return pgwIdentityCall{}
	}
}

func requireNoPGWIdentityCall(t *testing.T, calls chan pgwIdentityCall) {
	t.Helper()
	select {
	case c := <-calls:
		t.Fatalf("unexpected Notify-Request: %+v", c)
	case <-time.After(50 * time.Millisecond):
	}
}

// TS 23.401 §5.10.2 step 15: after the Modify Bearer Response of a
// non-handover PDN connection whose PGW the MME selected, one NOR carries the
// PGW identity.
func TestModifyBearerAcceptedSendsPGWIdentityNotify(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.nfCfg.MCC, srv.nfCfg.MNC = "311", "435"
	fake := &fakePGWIdentityS6a{calls: make(chan pgwIdentityCall, 4), code: 2001}
	srv.s6a = fake
	ue := pgwNotifyTestUE(srv, esm.RequestTypeInitial, false)

	srv.HandleMBRResult(ue.MMEUES1APID, "", &gtpv2.ModifyBearerResponse{Cause: gtpv2.CauseRequestAccepted}, nil)

	call := awaitPGWIdentityCall(t, fake.calls)
	if call.dest.SubscriberIMSI != "311435300070599" {
		t.Fatalf("NOR IMSI = %q", call.dest.SubscriberIMSI)
	}
	id := call.id
	if id.APN != "ims" || id.ContextIdentifier != 2 || !id.Address.Equal(net.ParseIP("10.90.250.92")) ||
		id.Host != "" || id.VisitedNetworkIdentifier != "mnc435.mcc311.3gppnetwork.org" {
		t.Fatalf("PGW identity = %+v", id)
	}

	// A later Modify Bearer for the same PDN does not repeat it.
	ue.Lock()
	ue.PDNs["ims"].State = "modify-bearer-pending"
	ue.Unlock()
	srv.HandleMBRResult(ue.MMEUES1APID, "", &gtpv2.ModifyBearerResponse{Cause: gtpv2.CauseRequestAccepted}, nil)
	requireNoPGWIdentityCall(t, fake.calls)
}

func TestModifyBearerAcceptedNoPGWIdentityNotify(t *testing.T) {
	for _, tc := range []struct {
		name        string
		requestType uint8
		fromHSS     bool
		failMBR     bool
	}{
		{"handover", esm.RequestTypeHandover, false, false},
		{"PGW from HSS", esm.RequestTypeInitial, true, false},
		{"Modify Bearer rejected", esm.RequestTypeInitial, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(&mockS11{})
			fake := &fakePGWIdentityS6a{calls: make(chan pgwIdentityCall, 4), code: 2001}
			srv.s6a = fake
			ue := pgwNotifyTestUE(srv, tc.requestType, tc.fromHSS)
			cause := gtpv2.CauseRequestAccepted
			if tc.failMBR {
				cause = gtpv2.CauseContextNotFound
			}
			srv.HandleMBRResult(ue.MMEUES1APID, "", &gtpv2.ModifyBearerResponse{Cause: cause}, nil)
			requireNoPGWIdentityCall(t, fake.calls)
		})
	}
}

// TS 29.272 §5.2.5.1.2: 5423 marks the subscriber "to be restored in HSS".
func TestPGWIdentityNotifyUnknownServingNodeMarksRestore(t *testing.T) {
	srv := newTestServer(&mockS11{})
	fake := &fakePGWIdentityS6a{calls: make(chan pgwIdentityCall, 1), code: diameterErrorUnknownServingNode}
	ue := pgwNotifyTestUE(srv, esm.RequestTypeInitial, false)

	srv.sendPGWIdentityNotify(fake, ue, roaming.S6aRequest{SubscriberIMSI: "311435300070599"}, s6a.PGWIdentity{APN: "ims"}, srv.log)

	ue.Lock()
	defer ue.Unlock()
	if !ue.SubscriberToBeRestoredInHSS {
		t.Fatal("subscriber not marked to be restored in HSS")
	}
}

// TS 29.272 §5.2.5.1.2: DIAMETER_ERROR_USER_UNKNOWN detaches the subscriber.
func TestPGWIdentityNotifyUserUnknownDetaches(t *testing.T) {
	srv := newTestServer(&mockS11{})
	fake := &fakePGWIdentityS6a{calls: make(chan pgwIdentityCall, 1), code: diameterErrorUserUnknown}
	ue := pgwNotifyTestUE(srv, esm.RequestTypeInitial, false)

	srv.sendPGWIdentityNotify(fake, ue, roaming.S6aRequest{SubscriberIMSI: "311435300070599"}, s6a.PGWIdentity{APN: "ims"}, srv.log)

	ue.Lock()
	defer ue.Unlock()
	if ue.EMMState == emm.StateRegistered {
		t.Fatal("UE still registered after NOA user unknown")
	}
}

// The attach PGW selection reaches the attach PDN context for the NOR
// decision.
func TestAttachCSRResultCarriesPGWSelection(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.22:36412"
	setupSendCapture(srv, remoteAddr)
	ue := setupAttachAcceptTestUE(t, srv, remoteAddr, noDCNRUENetworkCapability, 0)
	ue.Lock()
	ue.AttachSelectedPGW = net.ParseIP("10.90.250.92")
	ue.AttachSelectedPGWHost = "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org"
	ue.AttachPGWFromHSS = true
	ue.Unlock()

	srv.HandleCSRResult(ue.MMEUES1APID, &gtpv2.CreateSessionResponse{
		Cause:     gtpv2.CauseRequestAccepted,
		SGWC_TEID: 0x100,
		SGWC_IP:   net.ParseIP("10.0.0.2"),
		SGWU_TEID: 0x200,
		SGWU_IP:   net.ParseIP("10.0.0.3"),
		UEIPv4:    net.ParseIP("10.150.3.35"),
		EBI:       5,
	}, nil)

	ue.Lock()
	defer ue.Unlock()
	pdn := ue.PDNs["internet"]
	if pdn == nil || !pdn.SelectedPGW.Equal(net.ParseIP("10.90.250.92")) || !pdn.PGWFromHSS ||
		pdn.SelectedPGWHost != "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org" {
		t.Fatalf("attach PDN PGW selection = %+v", pdn)
	}
}

// A static pgw_address leaves the configured IP literal as the selection
// hostname; it is no FQDN, so the NOR carries the address and the Visited
// Network Identifier instead of a MIP-Home-Agent-Host.
func TestPGWIdentityNotifyIgnoresIPLiteralHost(t *testing.T) {
	srv := newTestServer(&mockS11{})
	srv.nfCfg.MCC, srv.nfCfg.MNC = "311", "435"
	fake := &fakePGWIdentityS6a{calls: make(chan pgwIdentityCall, 4), code: 2001}
	srv.s6a = fake
	ue := pgwNotifyTestUE(srv, esm.RequestTypeInitial, false)
	ue.Lock()
	ue.PDNs["ims"].SelectedPGWHost = "10.90.250.92"
	ue.Unlock()

	srv.HandleMBRResult(ue.MMEUES1APID, "", &gtpv2.ModifyBearerResponse{Cause: gtpv2.CauseRequestAccepted}, nil)

	id := awaitPGWIdentityCall(t, fake.calls).id
	if id.Host != "" || id.Realm != "" || id.VisitedNetworkIdentifier != "mnc435.mcc311.3gppnetwork.org" ||
		!id.Address.Equal(net.ParseIP("10.90.250.92")) {
		t.Fatalf("PGW identity = %+v", id)
	}
}
