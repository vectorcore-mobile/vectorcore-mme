package s1ap

import (
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/plmn"
	"github.com/vectorcore/mme/internal/roaming"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/sgsap"
	"github.com/vectorcore/mme/internal/uecontext"
)

// purCaptureS6a records Purge UE requests.
type purCaptureS6a struct {
	NoopS6aClient
	purs chan string
	locs chan uecontext.LastKnownLocation // same order as purs

	gutis chan *emm.GUTI // set by a test that checks it
}

func newPURCaptureS6a() *purCaptureS6a {
	return &purCaptureS6a{purs: make(chan string, 4), locs: make(chan uecontext.LastKnownLocation, 4)}
}

func (c *purCaptureS6a) SendPUR(imsi string, guti *emm.GUTI, loc uecontext.LastKnownLocation) error {
	c.locs <- loc
	if c.gutis != nil {
		c.gutis <- guti
	}
	c.purs <- imsi
	return nil
}
func (c *purCaptureS6a) SendAIRToHSS(roaming.S6aRequest, uint32) error { return nil }
func (c *purCaptureS6a) SendULRToHSS(roaming.S6aRequest, uint32) error { return nil }
func (c *purCaptureS6a) SendPURToHSS(req roaming.S6aRequest, guti *emm.GUTI, loc uecontext.LastKnownLocation) error {
	c.locs <- loc
	if c.gutis != nil {
		c.gutis <- guti
	}
	c.purs <- req.SubscriberIMSI
	return nil
}

func (c *purCaptureS6a) expectPUR(t *testing.T, imsi string) {
	t.Helper()
	select {
	case got := <-c.purs:
		if got != imsi {
			t.Fatalf("PUR for %s, want %s", got, imsi)
		}
	case <-time.After(time.Second):
		t.Fatal("no Purge UE request sent")
	}
}

func (c *purCaptureS6a) expectNoPUR(t *testing.T) {
	t.Helper()
	select {
	case got := <-c.purs:
		t.Fatalf("unexpected Purge UE request for %s", got)
	case <-time.After(100 * time.Millisecond):
	}
}

func setSGsAssociated(ue *uecontext.Context) {
	ue.Lock()
	ue.SGsState = uecontext.SGsUEAssociated
	ue.SGsVLRName = "vlr-1"
	ue.Unlock()
}

func implicitDetachSGsServer() (*Server, *fakeVLRManager, *purCaptureS6a) {
	srv, fake := sgsTestServer()
	srv.emmTimersCfg = config.EMMTimersConfig{ImplicitDetachSeconds: 1, ImplicitDetachCleanupTimeoutSeconds: 60}
	s6a := newPURCaptureS6a()
	srv.s6a = s6a
	return srv, fake, s6a
}

func idleRegisteredUE(srv *Server, imsi string) *uecontext.Context {
	ue := srv.ueManager.Allocate()
	ue.IMSI = imsi
	ue.EMMState, ue.ECMState = emm.StateRegistered, emm.ECMIdle
	ue.ImplicitDetachGeneration = 1
	ue.ImplicitDetachTimerActive = true
	ue.Roaming.HPLMN = plmn.PLMN{MCC: "001", MNC: "01"}
	ue.Roaming.ServingPLMN = plmn.PLMN{MCC: "001", MNC: "01"}
	ue.Roaming.SelectedHSSRealm = "epc.mnc001.mcc001.3gppnetwork.org"
	ue.PDNs["internet"] = &uecontext.PDNContext{APN: "internet", DefaultEBI: 5, SGWC_TEID: 100, SGWAddress: "192.0.2.1:2123"}
	return ue
}

func TestImplicitDetachSendsSGsIMSIDetachAndPUR(t *testing.T) {
	srv, fake, s6a := implicitDetachSGsServer()
	ue := idleRegisteredUE(srv, "001010000000501")
	setSGsAssociated(ue)

	srv.onImplicitDetachExpiry(ue.MMEUES1APID, ue, 1)

	fake.mu.Lock()
	ind, eps := fake.lastIMSIDetach, fake.lastEPSDetach
	fake.mu.Unlock()
	if ind == nil {
		t.Fatal("no SGsAP-IMSI-DETACH-INDICATION sent on implicit detach")
	}
	if ind.IMSI != ue.IMSI || ind.DetachType != sgsap.NonEPSDetachImplicitNetworkInitiated || ind.MMEName == "" {
		t.Fatalf("IMSI detach indication = %+v, want implicit network initiated for %s", ind, ue.IMSI)
	}
	if eps != nil {
		t.Fatalf("unexpected EPS-DETACH-INDICATION %+v", eps)
	}
	ue.Lock()
	if ue.SGsState != uecontext.SGsUENull || ue.SGsVLRName != "" {
		t.Fatalf("SGs state = %s/%q, want SGs-NULL", ue.SGsState, ue.SGsVLRName)
	}
	ue.Unlock()
	s6a.expectPUR(t, ue.IMSI)
}

func TestImplicitDetachWithoutSGsAssociationSendsOnlyPUR(t *testing.T) {
	srv, fake, s6a := implicitDetachSGsServer()
	ue := idleRegisteredUE(srv, "001010000000502")

	srv.onImplicitDetachExpiry(ue.MMEUES1APID, ue, 1)

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.lastIMSIDetach != nil || fake.lastEPSDetach != nil {
		t.Fatalf("detach indication sent for a UE with no SGs association: imsi=%+v eps=%+v", fake.lastIMSIDetach, fake.lastEPSDetach)
	}
	s6a.expectPUR(t, ue.IMSI)
}

func TestImplicitDetachSGsDisabledSendsNoIndication(t *testing.T) {
	srv, fake, _ := implicitDetachSGsServer()
	srv.sgsCfg.Enabled = false
	ue := idleRegisteredUE(srv, "001010000000503")
	setSGsAssociated(ue)

	srv.onImplicitDetachExpiry(ue.MMEUES1APID, ue, 1)

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.lastIMSIDetach != nil || fake.lastEPSDetach != nil {
		t.Fatal("detach indication sent with SGs disabled")
	}
}

func TestLocalDetachAfterTAURejectSendsSGsEPSDetachWithoutPUR(t *testing.T) {
	srv, fake := sgsTestServer()
	s6a := newPURCaptureS6a()
	srv.s6a = s6a
	srv.s11 = &dsrCaptureS11{mbrMockS11: newMBRMock(nil)}
	srv.nfCfg.TAIList = []config.TAIItem{{MCC: "001", MNC: "01", TAC: 1}}
	const addr = "10.10.80.4:36412"
	ch := setupSendCapture(srv, addr)
	ue := makeConnectedUEWithBearer(srv, addr)
	ue.Lock()
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x00, 0xF1, 0x10}, TAC: 0x7777} // not served
	ue.KNASint, ue.KNASenc = nil, nil
	ue.Roaming.HPLMN = plmn.PLMN{MCC: "001", MNC: "01"}
	ue.Roaming.ServingPLMN = plmn.PLMN{MCC: "001", MNC: "01"}
	ue.Roaming.SelectedHSSRealm = "epc.mnc001.mcc001.3gppnetwork.org"
	ue.Unlock()
	srv.ueManager.Register(ue)
	setSGsAssociated(ue)

	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x0A0B0C0E}
	tauPDU := buildPlainTAUNASPDU(emm.EPSUpdateTypeTA, guti)
	if err := srv.processTrackingAreaUpdate(ue, tauPDU[2:], zap.NewNop()); err != nil {
		t.Fatalf("processTrackingAreaUpdate: %v", err)
	}
	expectRejectThenRelease(t, ch, emm.MsgTrackingAreaUpdateReject, ue.MMEUES1APID, 100, ies.CauseNASNormalRelease)

	fake.mu.Lock()
	eps, imsiInd := fake.lastEPSDetach, fake.lastIMSIDetach
	fake.mu.Unlock()
	if eps == nil {
		t.Fatal("no SGsAP-EPS-DETACH-INDICATION sent on local detach")
	}
	if eps.IMSI != ue.IMSI || eps.DetachType != sgsap.EPSDetachNetworkInitiated {
		t.Fatalf("EPS detach indication = %+v, want network initiated for %s", eps, ue.IMSI)
	}
	if imsiInd != nil {
		t.Fatalf("unexpected IMSI-DETACH-INDICATION %+v", imsiInd)
	}
	ue.Lock()
	if ue.SGsState != uecontext.SGsUENull {
		t.Fatalf("SGs state = %s, want SGs-NULL", ue.SGsState)
	}
	ue.Unlock()
	s6a.expectNoPUR(t)

	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(ue.MMEUES1APID, 100))
}
