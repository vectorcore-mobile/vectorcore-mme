package s1ap

import (
	"net"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// The TAI and cell of a retained UE follow every S1AP message that carries
// them, so S11, SLg and S6a do not report a cell the UE has left.

var (
	oldCell = servingCell{plmn: [3]byte{0x00, 0xF1, 0x10}, eci: 0x0000101}
	// MCC 311, MNC 435: the NAS coding of a 3-digit MNC is not the S1AP one.
	newTAI      = ies.TAI{MCC: "311", MNC: "435", TAC: 7}
	newECGI     = ies.ECGI{MCC: "311", MNC: "435", ECGI: 0x0ABCD12}
	newNASPLMN  = [3]byte{0x13, 0x51, 0x34}
	newCell     = servingCell{plmn: newNASPLMN, eci: 0x0ABCD12}
	wantOldTAI  = emm.TAI{PLMN: oldCell.plmn, TAC: 1}
	wantNewTAI  = emm.TAI{PLMN: newNASPLMN, TAC: 7}
	locationSet = func(ue *uecontext.Context) {
		ue.Lock()
		tai := wantOldTAI
		ue.TAI = &tai
		oldCell.applyToLocked(ue)
		ue.Unlock()
	}
)

func checkLocation(t *testing.T, ue *uecontext.Context, tai emm.TAI, cell servingCell) {
	t.Helper()
	ue.Lock()
	defer ue.Unlock()
	if ue.TAI == nil || *ue.TAI != tai {
		t.Errorf("TAI = %+v, want %+v", ue.TAI, tai)
	}
	if got := servingCellLocked(ue); got != cell {
		t.Errorf("cell = %+v, want %+v", got, cell)
	}
}

// newTempUEOnNewCell is the temporary context of an Initial UE Message.
func newTempUEOnNewCell(srv *Server, addr string) *uecontext.Context {
	temp := newTempUE(srv, addr, 900)
	temp.Lock()
	srv.applyS1APLocationToUELocked(temp, &newTAI, &newECGI)
	temp.Unlock()
	return temp
}

func locationIEs(t *testing.T) []pdu.ProtocolIE {
	t.Helper()
	tai, err := ies.EncodeTAI(newTAI)
	if err != nil {
		t.Fatal(err)
	}
	ecgi, err := ies.EncodeECGI(newECGI)
	if err != nil {
		t.Fatal(err)
	}
	return []pdu.ProtocolIE{
		{ID: pdu.IECGI, Criticality: aper.CriticalityIgnore, Value: ecgi},
		{ID: pdu.IETAI, Criticality: aper.CriticalityIgnore, Value: tai},
	}
}

func TestServingCellFollowsIdleReturn(t *testing.T) {
	const addr = "10.10.90.1:36412"
	setup := func(t *testing.T) (*Server, *uecontext.Context, uint8, uint32) {
		srv := newTAUTestServer()
		srv.nfCfg.TAIList = append(srv.nfCfg.TAIList, srv.nfCfg.TAIList[0])
		srv.nfCfg.TAIList[1].MCC, srv.nfCfg.TAIList[1].MNC, srv.nfCfg.TAIList[1].TAC = newTAI.MCC, newTAI.MNC, newTAI.TAC
		setupSendCapture(srv, addr)
		ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
		locationSet(ue)
		return srv, ue, mmec, mtmsi
	}

	t.Run("service request", func(t *testing.T) {
		srv, ue, mmec, mtmsi := setup(t)
		srv.handleServiceRequest(newTempUEOnNewCell(srv, addr), mmec, mtmsi, nil, true, &newTAI, buildSRPDU(1))
		checkLocation(t, ue, wantNewTAI, newCell)
	})
	t.Run("service request with a bad MAC", func(t *testing.T) {
		srv, ue, mmec, mtmsi := setup(t)
		srv.handleServiceRequest(newTempUEOnNewCell(srv, addr), mmec, mtmsi, nil, true, &newTAI, []byte{0xC7, 0x01, 0x12, 0x34})
		checkLocation(t, ue, wantOldTAI, oldCell)
	})
	t.Run("extended service request", func(t *testing.T) {
		srv, ue, _, _ := setup(t)
		srv.resumeIdleUEFromInitialUE(newTempUEOnNewCell(srv, addr), ue, &newTAI, srv.log)
		checkLocation(t, ue, wantNewTAI, newCell)
	})
	t.Run("tracking area update", func(t *testing.T) {
		srv, ue, _, _ := setup(t)
		srv.handleIdleTAUMessage(newTempUEOnNewCell(srv, addr), &newTAI, buildPlainTAUNASPDU(emm.EPSUpdateTypeTA, ue.GUTI))
		checkLocation(t, ue, wantNewTAI, newCell)
	})
	t.Run("detach", func(t *testing.T) {
		srv, ue, mmec, mtmsi := setup(t)
		srv.s11 = &mockS11{}
		nasPDU := buildProtectedDetachPDU(t, ue.GUTI, emm.DetachTypeNormal, 1)
		srv.handleInitialUEDetach(newTempUEOnNewCell(srv, addr), mmec, mtmsi, nil, true, &newTAI, nasPDU)
		checkLocation(t, ue, wantNewTAI, newCell)
	})
	t.Run("cell unknown", func(t *testing.T) {
		srv, ue, mmec, mtmsi := setup(t)
		srv.handleServiceRequest(newTempUE(srv, addr, 900), mmec, mtmsi, nil, true, nil, buildSRPDU(1))
		checkLocation(t, ue, wantOldTAI, oldCell)
	})
}

func TestServingCellFollowsPathSwitch(t *testing.T) {
	const addr = "10.10.90.2:36412"
	for _, tc := range []struct {
		name   string
		mbrErr error
		tai    emm.TAI
		cell   servingCell
	}{
		{"accepted", nil, wantNewTAI, newCell},
		{"refused by the S-GW", net.ErrClosed, wantOldTAI, oldCell},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newPathSwitchTestServer(newMBRMock(tc.mbrErr))
			ch := setupSendCapture(srv, addr)
			ue := makeConnectedUEWithBearer(srv, addr)
			locationSet(ue)
			ieList := buildPathSwitchIEList(ue.MMEUES1APID, 300, 5, 0x99887766, net.ParseIP("10.1.2.99").To4())
			srv.handlePathSwitchRequest(addr, &pdu.PDU{ProcedureCode: pdu.ProcPathSwitchRequest}, append(ieList, locationIEs(t)...))
			if _, ok := waitMsg(ch, time.Second); !ok {
				t.Fatal("no answer to the Path Switch Request")
			}
			checkLocation(t, ue, tc.tai, tc.cell)
		})
	}
}

func TestServingCellFollowsHandoverNotify(t *testing.T) {
	for _, tc := range []struct {
		name string
		loc  func(*testing.T) []pdu.ProtocolIE
		tai  emm.TAI
		cell servingCell
	}{
		{"location present", locationIEs, wantNewTAI, newCell},
		{"location unreadable", func(*testing.T) []pdu.ProtocolIE {
			return []pdu.ProtocolIE{{ID: pdu.IECGI, Value: []byte{1}}, {ID: pdu.IETAI, Value: []byte{1}}}
		}, wantOldTAI, oldCell},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, srcCh, tgtCh := setupTwoENBServer(newMBRMock(nil))
			ue := makeHOUE(srv)
			locationSet(ue)
			id := ue.MMEUES1APID
			srv.handleHandoverRequired(srcAddr, &pdu.PDU{}, buildHORequiredIEs(id, srcENBID, buildTargetIDBytes(tgtGlobalID)))
			if _, ok := waitMsg(tgtCh, time.Second); !ok {
				t.Fatal("no Handover Request")
			}
			srv.handleHandoverRequestAck(tgtAddr, &pdu.PDU{}, buildHORequestAckIEs(id, tgtENBID, 5, 0xBEEF0001, net.ParseIP("10.20.30.50").To4()))
			if _, ok := waitMsg(srcCh, time.Second); !ok {
				t.Fatal("no Handover Command")
			}
			checkLocation(t, ue, wantOldTAI, oldCell)
			srv.handleHandoverNotify(tgtAddr, &pdu.PDU{}, append(buildHONotifyIEs(id, tgtENBID), tc.loc(t)...))
			checkLocation(t, ue, tc.tai, tc.cell)
		})
	}
}

// The PUR has the location of the UE at the time of the detach.
func TestPURHasLastKnownLocation(t *testing.T) {
	check := func(t *testing.T, s6a *purCaptureS6a, imsi string, tai emm.TAI, cell servingCell, age uint32) {
		t.Helper()
		s6a.expectPUR(t, imsi)
		loc := <-s6a.locs
		if loc.TAI == nil || *loc.TAI != tai {
			t.Errorf("TAI = %+v, want %+v", loc.TAI, tai)
		}
		if loc.ECGI == nil || (servingCell{loc.ECGI.PLMN, loc.ECGI.ECI}) != cell {
			t.Errorf("ECGI = %+v, want %+v", loc.ECGI, cell)
		}
		if loc.AgeMinutes == nil || *loc.AgeMinutes != age {
			t.Errorf("age = %v, want %d", loc.AgeMinutes, age)
		}
	}
	t.Run("implicit detach", func(t *testing.T) {
		srv, _, s6a := implicitDetachSGsServer()
		ue := idleRegisteredUE(srv, "001010000000511")
		locationSet(ue)
		ue.LastReachabilityRefresh = time.Now().Add(-65*time.Minute - 30*time.Second)
		srv.onImplicitDetachExpiry(ue.MMEUES1APID, ue, 1)
		check(t, s6a, ue.IMSI, wantOldTAI, oldCell, 65)
	})
	t.Run("detach from idle on another cell", func(t *testing.T) {
		const addr = "10.10.90.3:36412"
		srv := newTAUTestServer()
		s6a := newPURCaptureS6a()
		srv.s6a, srv.s11 = s6a, &mockS11{}
		setupSendCapture(srv, addr)
		ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
		locationSet(ue)
		ue.Roaming = idleRegisteredUE(srv, "001010000000512").Roaming
		ue.LastReachabilityRefresh = time.Now().Add(-time.Hour)
		nasPDU := buildProtectedDetachPDU(t, ue.GUTI, emm.DetachTypeNormal, 1)
		srv.handleInitialUEDetach(newTempUEOnNewCell(srv, addr), mmec, mtmsi, nil, true, &newTAI, nasPDU)
		check(t, s6a, ue.IMSI, wantNewTAI, newCell, 0)
	})
}
