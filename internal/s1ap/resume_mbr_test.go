package s1ap

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

const v2ENBUEID = uint32(0x91)

// v2S11 is v1S11 that also records Modify Bearer Requests.
type v2S11 struct {
	v1S11
	mbrMu sync.Mutex
	mbrs  []gtpv2.ModifyBearerRequest
}

func (m *v2S11) SendMBR(_ uint32, r *gtpv2.ModifyBearerRequest) error {
	m.mbrMu.Lock()
	defer m.mbrMu.Unlock()
	cp := *r
	cp.Bearers = append([]gtpv2.ModifyBearer(nil), r.Bearers...)
	m.mbrs = append(m.mbrs, cp)
	return nil
}

func (m *v2S11) mbrList() []gtpv2.ModifyBearerRequest {
	m.mbrMu.Lock()
	defer m.mbrMu.Unlock()
	return append([]gtpv2.ModifyBearerRequest(nil), m.mbrs...)
}

// mbrFor waits for the resume MBR sent on the session sgwcTEID.
func (m *v2S11) mbrFor(t *testing.T, sgwcTEID uint32) gtpv2.ModifyBearerRequest {
	t.Helper()
	var got gtpv2.ModifyBearerRequest
	waitFor(t, "resume MBR", func() bool {
		for _, r := range m.mbrList() {
			if r.SGWC_TEID == sgwcTEID {
				got = r
				return true
			}
		}
		return false
	})
	return got
}

// newV2ResumeFixture is an internet + IMS UE whose Service Request resume
// is waiting for the Initial Context Setup Response.
func newV2ResumeFixture(t *testing.T, addr string) (*Server, *v2S11, *uecontext.Context, chan []byte) {
	t.Helper()
	srv, _, ue, ch, _ := newV1TAUFixture(t, addr)
	mock := &v2S11{}
	srv.s11 = mock
	ue.Lock()
	ue.ENBGlobalID, ue.ENBS1APID = addr, v2ENBUEID
	ue.S1BindingState = uecontext.S1BindingActive
	ue.AttachStep = uecontext.AttachStepWaitingICSRespSR
	ue.Unlock()
	t.Cleanup(func() {
		ue.Lock()
		ue.StopAllTimers()
		ue.Unlock()
	})
	return srv, mock, ue, ch
}

func sendResumeICSResponse(srv *Server, ue *uecontext.Context, addr string, setup []uint8, failed []uint8) {
	ue.Lock()
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(v2ENBUEID)},
	}
	if len(setup) > 0 {
		items := make([]ERABSetupSuccess, 0, len(setup))
		for _, ebi := range setup {
			items = append(items, ERABSetupSuccess{EBI: ebi, ENBS1UAddr: net.IPv4(192, 168, 1, 1).To4(), ENBS1UTEID: 0x50000000 | uint32(ebi)})
		}
		ieList = append(ieList, pdu.ProtocolIE{ID: pdu.IEERABSetupListCtxtSURes, Criticality: aper.CriticalityIgnore, Value: encodeICSResponseSetupListForTest(items)})
	}
	if len(failed) > 0 {
		items := make([]ERABSetupFailure, 0, len(failed))
		for _, ebi := range failed {
			items = append(items, ERABSetupFailure{EBI: ebi, CauseGroup: uint8(ies.CauseGroupRadioNetwork), Cause: uint32(ies.CauseRadioNetworkUnspecified)})
		}
		ieList = append(ieList, pdu.ProtocolIE{ID: pdu.IEERABFailedToSetupListCtxtSURes, Criticality: aper.CriticalityIgnore, Value: encodeERABFailedToSetupListForTest(items)})
	}
	srv.handleInitialContextSetupResponse(addr, &pdu.PDU{
		Type:          pdu.PDUTypeSuccessfulOutcome,
		ProcedureCode: pdu.ProcInitialContextSetup,
		Criticality:   aper.CriticalityIgnore,
	}, ieList)
}

func answerMBR(srv *Server, ue *uecontext.Context, req gtpv2.ModifyBearerRequest, cause uint8) {
	ue.Lock()
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	srv.HandleMBRResult(mmeID, req.CorrelationID, &gtpv2.ModifyBearerResponse{Cause: cause}, nil)
}

// nextESMDeactivate returns the EBI and ESM cause of the next Deactivate EPS
// Bearer Context Request sent to the UE, or ok=false if none comes.
func nextESMDeactivate(t *testing.T, ch chan []byte, within time.Duration) (ebi, cause uint8, ok bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return 0, 0, false
		}
		_, nasPDU, got := nextS1AP(t, ch, left)
		if !got {
			return 0, 0, false
		}
		plain := nasPDU
		if len(nasPDU) > 6 && nasPDU[0]>>4 != 0 {
			plain = nasPDU[6:]
		}
		if len(plain) >= 4 && plain[0]&0x0f == esm.PDEPSSessionMgmt && plain[2] == esm.MsgDeactivateEPSBearerContextRequest {
			return plain[0] >> 4, plain[3], true
		}
	}
}

func pdnByAPN(ue *uecontext.Context, apn string) (uecontext.PDNContext, bool) {
	ue.Lock()
	defer ue.Unlock()
	if p := ue.PDNs[apn]; p != nil {
		return *p, true
	}
	return uecontext.PDNContext{}, false
}

// V2a: an IMS Modify Bearer failure from an earlier connection no longer
// keeps IMS out of the resume, and a successful resume MBR makes it ready
// for dedicated (voice) bearers again.
func TestResumeClearsEarlierIMSModifyBearerFailure(t *testing.T) {
	const addr = "10.10.96.1:36412"
	srv, mock, ue, _ := newV2ResumeFixture(t, addr)
	ue.Lock()
	ims := ue.PDNs["ims"]
	ims.ModifyBearerFailed, ims.ModifyBearerSent, ims.ModifyBearerAccepted = true, true, false
	ims.State = "modify-bearer-failed"
	bearers, err := srv.serviceRequestResumeBearersLocked(ue)
	ue.Unlock()
	if err != nil {
		t.Fatalf("resume bearers: %v", err)
	}
	has := map[uint8]bool{}
	for _, b := range bearers {
		has[b.EBI] = true
	}
	if !has[6] || !has[7] {
		t.Fatalf("resume ICS bearers %v, want IMS default 6 and voice 7 included", bearers)
	}
	if p, _ := pdnByAPN(ue, "ims"); p.ModifyBearerFailed || p.ModifyBearerSent {
		t.Fatalf("IMS flags failed=%v sent=%v, want cleared", p.ModifyBearerFailed, p.ModifyBearerSent)
	}

	sendResumeICSResponse(srv, ue, addr, []uint8{5, 6, 7}, nil)
	answerMBR(srv, ue, mock.mbrFor(t, v1IMSS11), gtpv2.CauseRequestAccepted)
	answerMBR(srv, ue, mock.mbrFor(t, v1InternetS11), gtpv2.CauseRequestAccepted)

	waitFor(t, "IMS ready", func() bool {
		ue.Lock()
		defer ue.Unlock()
		return linkedBearerReadyLocked(ue, 6) && ue.PDNs["ims"].ModifyBearerAccepted
	})
}

// V2a: a PDN being disconnected keeps its state.
func TestResumeKeepsFailureOfDisconnectingPDN(t *testing.T) {
	ue := uecontext.NewManager().Allocate()
	ue.Lock()
	defer ue.Unlock()
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {APN: "ims", DefaultEBI: 6, ModifyBearerFailed: true, DisconnectRequested: true},
	}
	if cleared := clearIdleModifyBearerFailuresLocked(ue); len(cleared) != 0 || !ue.PDNs["ims"].ModifyBearerFailed {
		t.Fatalf("cleared %v, want disconnecting PDN left alone", cleared)
	}
}

// V2b: the S-GW lost the IMS session. The PDN is released and the UE asked
// to re-establish it with ESM #39; the internet PDN is not touched.
func TestResumeMBRContextNotFoundReactivatesIMS(t *testing.T) {
	const addr = "10.10.96.2:36412"
	srv, mock, ue, ch := newV2ResumeFixture(t, addr)

	sendResumeICSResponse(srv, ue, addr, []uint8{5, 6, 7}, nil)
	answerMBR(srv, ue, mock.mbrFor(t, v1InternetS11), gtpv2.CauseRequestAccepted)
	answerMBR(srv, ue, mock.mbrFor(t, v1IMSS11), gtpv2.CauseContextNotFound)

	ebi, cause, ok := nextESMDeactivate(t, ch, 500*time.Millisecond)
	if !ok {
		t.Fatal("no Deactivate EPS Bearer Context Request")
	}
	if ebi != 6 || cause != esm.ESMCauseReactivationRequested {
		t.Fatalf("Deactivate EBI %d cause %#x, want EBI 6 cause #39 (0x27)", ebi, cause)
	}
	if p, ok := pdnByAPN(ue, "ims"); ok && !p.DisconnectByNetwork {
		t.Fatalf("IMS PDN state %q, want network disconnect", p.State)
	}
	if p, ok := pdnByAPN(ue, "internet"); !ok || pdnDisconnectInProgress(&p) || !p.ModifyBearerAccepted {
		t.Fatalf("internet PDN %+v, want kept and accepted", p)
	}
}

// V2b: a lost primary session is not disconnected here (no PDN would be
// left); it stays for the restart handling.
func TestResumeMBRContextNotFoundOnPrimaryKeepsIt(t *testing.T) {
	const addr = "10.10.96.3:36412"
	srv, mock, ue, ch := newV2ResumeFixture(t, addr)

	sendResumeICSResponse(srv, ue, addr, []uint8{5, 6, 7}, nil)
	answerMBR(srv, ue, mock.mbrFor(t, v1InternetS11), gtpv2.CauseContextNotFound)
	answerMBR(srv, ue, mock.mbrFor(t, v1IMSS11), gtpv2.CauseRequestAccepted)

	if _, _, ok := nextESMDeactivate(t, ch, 150*time.Millisecond); ok {
		t.Fatal("primary PDN was deactivated")
	}
	if p, ok := pdnByAPN(ue, "internet"); !ok || pdnDisconnectInProgress(&p) {
		t.Fatalf("primary PDN %+v, want kept", p)
	}
}

// V2b: IMS activation Modify Bearer answered Context Not Found.
func TestIMSActivationMBRContextNotFoundReactivatesIMS(t *testing.T) {
	const addr = "10.10.96.4:36412"
	srv, _, ue, ch := newV2ResumeFixture(t, addr)
	ue.Lock()
	ue.AttachStep = uecontext.AttachStepNone
	ims := ue.PDNs["ims"]
	ims.ERABEstablished, ims.ModifyBearerSent, ims.ModifyBearerAccepted = true, true, false
	ims.ENBU_TEID, ims.ENBU_IP = 0x60000006, net.IPv4(192, 168, 1, 1).To4()
	ims.State = "modify-bearer-pending"
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	srv.HandleMBRResult(mmeID, "", &gtpv2.ModifyBearerResponse{Cause: gtpv2.CauseContextNotFound}, nil)

	ebi, cause, ok := nextESMDeactivate(t, ch, 500*time.Millisecond)
	if !ok || ebi != 6 || cause != esm.ESMCauseReactivationRequested {
		t.Fatalf("Deactivate ok=%v EBI %d cause %#x, want EBI 6 cause #39", ok, ebi, cause)
	}
}

// V2c: the eNB did not set up the IMS bearers. The IMS PDN is deactivated
// locally (session deleted, no NAS to the UE), and only the internet bearer
// goes in the Modify Bearer Request.
func TestResumeICSFailedIMSDeactivatedLocally(t *testing.T) {
	const addr = "10.10.96.5:36412"
	srv, mock, ue, ch := newV2ResumeFixture(t, addr)

	sendResumeICSResponse(srv, ue, addr, []uint8{5}, []uint8{6, 7})

	waitFor(t, "IMS DSR", func() bool { _, dsr, _ := mock.counts(); return dsr == 1 })
	if d := mock.lastDSR(); d.SGWC_TEID != v1IMSS11 || d.EBI != 6 {
		t.Fatalf("DSR TEID %#x EBI %d, want IMS session", d.SGWC_TEID, d.EBI)
	}
	if _, _, cmd := mock.counts(); cmd != 0 {
		t.Fatalf("Delete Bearer Commands = %d, want 0 (voice bearer goes with its PDN)", cmd)
	}
	mock.mbrFor(t, v1InternetS11)
	for _, r := range mock.mbrList() {
		if r.SGWC_TEID == v1IMSS11 {
			t.Fatalf("MBR sent for the failed IMS session: %+v", r)
		}
	}
	if _, _, ok := nextESMDeactivate(t, ch, 100*time.Millisecond); ok {
		t.Fatal("ESM signalling sent for a local deactivation")
	}
}

// V2c: a failed dedicated bearer on a kept PDN gets a Delete Bearer Command.
func TestResumeICSFailedVoiceBearerDeleted(t *testing.T) {
	const addr = "10.10.96.6:36412"
	srv, mock, ue, _ := newV2ResumeFixture(t, addr)

	sendResumeICSResponse(srv, ue, addr, []uint8{5, 6}, []uint8{7})

	waitFor(t, "Delete Bearer Command", func() bool { _, _, cmd := mock.counts(); return cmd == 1 })
	if _, dsr, _ := mock.counts(); dsr != 0 {
		t.Fatalf("DSR = %d, want 0", dsr)
	}
	ue.Lock()
	_, voice := ue.DedicatedBearers[7]
	ue.Unlock()
	if voice {
		t.Fatal("voice bearer 7 still present")
	}
}

// V2c: the primary PDN is kept when its E-RAB fails.
func TestResumeICSFailedPrimaryKept(t *testing.T) {
	const addr = "10.10.96.7:36412"
	srv, mock, ue, _ := newV2ResumeFixture(t, addr)

	sendResumeICSResponse(srv, ue, addr, []uint8{6, 7}, []uint8{5})

	mock.mbrFor(t, v1IMSS11)
	if _, dsr, cmd := mock.counts(); dsr != 0 || cmd != 0 {
		t.Fatalf("DSR=%d commands=%d, want none", dsr, cmd)
	}
	if p, ok := pdnByAPN(ue, "internet"); !ok || pdnDisconnectInProgress(&p) {
		t.Fatalf("primary PDN %+v, want kept", p)
	}
}
