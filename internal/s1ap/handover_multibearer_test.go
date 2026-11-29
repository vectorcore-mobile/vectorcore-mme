package s1ap

import (
	"net"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

var (
	mbInternetSGWU = net.ParseIP("10.99.1.2").To4()
	mbIMSSGWU      = net.ParseIP("10.99.1.6").To4()
	mbTargetIP     = net.ParseIP("10.20.30.50").To4()
)

const (
	mbSGWAddr          = "10.99.1.1:2123"
	mbIMSS11TEID       = uint32(0xAABB0006)
	mbInternetSGWUTEID = uint32(0xCCDD0001)
	mbIMSSGWUTEID      = uint32(0xCCDD0006)
	mbVoiceSGWUTEID    = uint32(0xCCDD0007)
)

// voiceBearerQoS is a GTPv2 Bearer QoS IE value for QCI 1 with MBR 128 kbit/s
// and GBR 64 kbit/s in each direction.
func voiceBearerQoS() []byte {
	b := make([]byte, 22)
	b[0] = 0x08 // ARP: PL 2
	b[1] = 1    // QCI
	put := func(off int, kbps uint64) {
		for i := 4; i >= 0; i-- {
			b[off+i] = byte(kbps)
			kbps >>= 8
		}
	}
	put(2, 128) // MBR UL
	put(7, 128) // MBR DL
	put(12, 64) // GBR UL
	put(17, 64) // GBR DL
	return b
}

// makeMultiBearerHOUE is makeHOUE plus an IMS PDN (EBI 6, its own S-GW S1-U
// endpoint) carrying a GBR voice bearer (EBI 7, QCI 1).
func makeMultiBearerHOUE(srv *Server) *uecontext.Context {
	ue := makeHOUE(srv)
	ue.Lock()
	defer ue.Unlock()
	ue.SubscriberAPNConfigs["ims"] = uecontext.SubscriberAPNConfig{
		ServiceSelection:        "ims",
		PDNType:                 gtpv2.PDNTypeIPv4,
		QCI:                     5,
		ARPPriority:             1,
		PreemptionCapability:    false,
		PreemptionVulnerability: false,
		APNAMBRDown:             256,
		APNAMBRUp:               256,
	}
	ue.SGWAddress = mbSGWAddr
	ue.PDNs["internet"] = &uecontext.PDNContext{
		APN:             "internet",
		DefaultEBI:      5,
		SGWAddress:      mbSGWAddr,
		SGWC_TEID:       ue.SGWC_TEID,
		SGWU_TEID:       mbInternetSGWUTEID,
		SGWU_IP:         append(net.IP(nil), mbInternetSGWU...),
		NASAccepted:     true,
		ERABEstablished: true,
		State:           "active",
	}
	ue.PDNs["ims"] = &uecontext.PDNContext{
		APN:             "ims",
		DefaultEBI:      6,
		SGWAddress:      mbSGWAddr,
		SGWC_TEID:       mbIMSS11TEID,
		SGWU_TEID:       mbIMSSGWUTEID,
		SGWU_IP:         append(net.IP(nil), mbIMSSGWU...),
		NASAccepted:     true,
		ERABEstablished: true,
		State:           "active",
	}
	ue.DedicatedBearers[7] = &uecontext.DedicatedBearerContext{
		AssignedEBI:     7,
		LinkedEBI:       6,
		QCI:             1,
		ARP:             0x08, // PL 2, pre-emption capable and vulnerable
		BearerQoS:       voiceBearerQoS(),
		SGWS1UTEID:      mbVoiceSGWUTEID,
		SGWS1UIP:        append(net.IP(nil), mbIMSSGWU...),
		NASAccepted:     true,
		ERABEstablished: true,
		State:           "active",
	}
	return ue
}

type admittedTestItem struct {
	ebi           uint8
	teid          uint32
	withDLForward bool
}

// buildERABAdmittedListMulti encodes an E-RABAdmittedList; items may carry
// the optional DL data-forwarding tunnel.
func buildERABAdmittedListMulti(items ...admittedTestItem) []byte {
	ow := aper.NewBitWriter()
	_ = aper.EncodeConstrainedWholeNumber(ow, int64(len(items)), 1, 256)
	ow.AlignToByte()
	writeAddr := func(w *aper.BitWriter, ip net.IP) {
		w.WriteBit(0)
		_ = aper.EncodeConstrainedWholeNumber(w, 32, 1, 160)
		w.AlignToByte()
		w.WriteOctets(ip.To4())
	}
	writeTEID := func(w *aper.BitWriter, teid uint32) {
		w.AlignToByte()
		w.WriteOctets([]byte{byte(teid >> 24), byte(teid >> 16), byte(teid >> 8), byte(teid)})
	}
	for _, it := range items {
		iw := aper.NewBitWriter()
		iw.WriteBit(0) // extension
		fwd := uint8(0)
		if it.withDLForward {
			fwd = 1
		}
		iw.WriteBit(fwd) // dL-transportLayerAddress
		iw.WriteBit(fwd) // dL-gTP-TEID
		iw.WriteBit(0)   // uL-TransportLayerAddress
		iw.WriteBit(0)   // uL-GTP-TEID
		iw.WriteBit(0)   // iE-Extensions
		_ = aper.EncodeConstrainedWholeNumber(iw, int64(it.ebi), 0, 15)
		writeAddr(iw, mbTargetIP)
		writeTEID(iw, it.teid)
		if it.withDLForward {
			writeAddr(iw, net.ParseIP("10.20.30.51"))
			writeTEID(iw, it.teid|0xF0000000)
		}
		inner := pdu.EncodeIEContainer([]pdu.ProtocolIE{
			{ID: pdu.IEERABAdmittedItem, Criticality: aper.CriticalityIgnore, Value: iw.Bytes()},
		})
		ow.WriteOctets(inner[2:])
	}
	return ow.Bytes()
}

func hoRequestAckIEs(mmeUEID uint32, admittedList []byte) []pdu.ProtocolIE {
	return []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(tgtENBID)},
		{ID: pdu.IEERABAdmittedList, Criticality: aper.CriticalityReject, Value: admittedList},
		{ID: pdu.IETargetToSourceTransparentContainer, Criticality: aper.CriticalityReject, Value: []byte{0xCC, 0xDD}},
	}
}

// startMultiBearerHO sends Handover Required and returns the E-RAB list of the
// Handover Request sent to the target.
func startMultiBearerHO(t *testing.T, srv *Server, tgtCh chan []byte, ue *uecontext.Context) []normalizedERABSetupItem {
	t.Helper()
	srv.handleHandoverRequired(srcAddr, &pdu.PDU{}, buildHORequiredIEs(ue.MMEUES1APID, srcENBID, buildTargetIDBytes(tgtGlobalID)))
	raw, ok := waitMsg(tgtCh, 200*time.Millisecond)
	if !ok {
		t.Fatal("no Handover Request sent to target")
	}
	list, ok := ieValueByID(t, raw, pdu.IEERABToBeSetupListHOReq)
	if !ok {
		t.Fatal("Handover Request missing E-RABToBeSetupListHOReq")
	}
	return decodeHandoverRequestERABList(t, list)
}

func TestHandoverRequest_OffersEveryEstablishedBearer(t *testing.T) {
	srv, _, tgtCh := setupTwoENBServer(newMBRMock(nil))
	ue := makeMultiBearerHOUE(srv)

	items := startMultiBearerHO(t, srv, tgtCh, ue)

	if len(items) != 3 {
		t.Fatalf("Handover Request offers %d E-RABs, want 3: %+v", len(items), items)
	}
	byEBI := make(map[uint8]normalizedERABSetupItem, len(items))
	for _, it := range items {
		if it.SingleContainerIEID != pdu.IEERABToBeSetupItemHOReq || it.SingleContainerCriticality != aper.CriticalityReject {
			t.Fatalf("E-RAB %d container IE %d/%v, want %d/reject", it.EBI, it.SingleContainerIEID, it.SingleContainerCriticality, pdu.IEERABToBeSetupItemHOReq)
		}
		if it.TransportAddressBits != 32 {
			t.Fatalf("E-RAB %d transport address %d bits, want 32", it.EBI, it.TransportAddressBits)
		}
		byEBI[it.EBI] = it
	}

	internet, ims, voice := byEBI[5], byEBI[6], byEBI[7]
	if internet.QCI != 9 || internet.ARPPriority != 8 || internet.SGWS1UTEID != mbInternetSGWUTEID || internet.SGWS1UIPv4 != mbInternetSGWU.String() {
		t.Errorf("internet E-RAB = %+v", internet)
	}
	if internet.GBRQosInformationPresent {
		t.Errorf("internet E-RAB carries GBR QoS")
	}
	if ims.QCI != 5 || ims.ARPPriority != 1 || ims.SGWS1UTEID != mbIMSSGWUTEID || ims.SGWS1UIPv4 != mbIMSSGWU.String() {
		t.Errorf("IMS E-RAB = %+v", ims)
	}
	if voice.QCI != 1 || voice.ARPPriority != 2 || voice.SGWS1UTEID != mbVoiceSGWUTEID || voice.SGWS1UIPv4 != mbIMSSGWU.String() {
		t.Errorf("voice E-RAB = %+v", voice)
	}
	if !voice.GBRQosInformationPresent ||
		voice.MaxBitrateDL != 128000 || voice.MaxBitrateUL != 128000 ||
		voice.GuaranteedBitrateDL != 64000 || voice.GuaranteedBitrateUL != 64000 {
		t.Errorf("voice E-RAB GBR QoS = %+v", voice)
	}

	ue.Lock()
	requested := append([]uint8(nil), ue.HORequestedEBIs...)
	ue.Unlock()
	if len(requested) != 3 {
		t.Fatalf("HORequestedEBIs = %v, want 3 entries", requested)
	}
}

func TestHandoverRequestAck_AllAdmitted(t *testing.T) {
	srv, srcCh, tgtCh := setupTwoENBServer(newMBRMock(nil))
	ue := makeMultiBearerHOUE(srv)
	startMultiBearerHO(t, srv, tgtCh, ue)

	srv.handleHandoverRequestAck(tgtAddr, &pdu.PDU{}, hoRequestAckIEs(ue.MMEUES1APID, buildERABAdmittedListMulti(
		admittedTestItem{ebi: 6, teid: 0xBEEF0006, withDLForward: true},
		admittedTestItem{ebi: 7, teid: 0xBEEF0007},
		admittedTestItem{ebi: 5, teid: 0xBEEF0005},
	)))

	raw, ok := waitMsg(srcCh, 200*time.Millisecond)
	if !ok {
		t.Fatal("no Handover Command to source")
	}
	if decodePDUType(raw) != pdu.PDUTypeSuccessfulOutcome || decodeProcCode(raw) != pdu.ProcHandoverPreparation {
		t.Fatalf("expected Handover Command, got type %d proc %d", decodePDUType(raw), decodeProcCode(raw))
	}
	if _, ok := ieValueByID(t, raw, pdu.IEERABtoReleaseListHOCmd); ok {
		t.Fatal("Handover Command lists E-RABs to release although all were admitted")
	}

	ue.Lock()
	defer ue.Unlock()
	if ue.HOState != uecontext.HOStateExecuting {
		t.Fatalf("HOState = %d, want executing", ue.HOState)
	}
	if len(ue.HOAdmittedBearers) != 3 || len(ue.HONotAdmittedEBIs) != 0 {
		t.Fatalf("admitted=%+v notAdmitted=%v", ue.HOAdmittedBearers, ue.HONotAdmittedEBIs)
	}
	if ue.HOTargetENBU_TEID != 0xBEEF0005 || !ue.HOTargetENBU_IP.Equal(mbTargetIP) {
		t.Fatalf("primary target endpoint = %#x %v, want 0xBEEF0005 %v", ue.HOTargetENBU_TEID, ue.HOTargetENBU_IP, mbTargetIP)
	}
	for _, b := range ue.HOAdmittedBearers {
		if b.ENBU_TEID != 0xBEEF0000|uint32(b.EBI) {
			t.Fatalf("admitted E-RAB %d TEID %#x", b.EBI, b.ENBU_TEID)
		}
	}
}

func TestHandoverRequestAck_PartialAdmissionListsReleasedERABs(t *testing.T) {
	srv, srcCh, tgtCh := setupTwoENBServer(newMBRMock(nil))
	ue := makeMultiBearerHOUE(srv)
	startMultiBearerHO(t, srv, tgtCh, ue)

	srv.handleHandoverRequestAck(tgtAddr, &pdu.PDU{}, hoRequestAckIEs(ue.MMEUES1APID, buildERABAdmittedListMulti(
		admittedTestItem{ebi: 5, teid: 0xBEEF0005},
		admittedTestItem{ebi: 6, teid: 0xBEEF0006},
	)))

	raw, ok := waitMsg(srcCh, 200*time.Millisecond)
	if !ok {
		t.Fatal("no Handover Command to source")
	}
	release, ok := ieValueByID(t, raw, pdu.IEERABtoReleaseListHOCmd)
	if !ok {
		t.Fatal("Handover Command missing E-RABtoReleaseListHOCmd")
	}
	want := encodeERABReleaseList([]ERABReleaseItem{{EBI: 7, CauseGroup: ies.CauseGroupRadioNetwork, Cause: ies.CauseRadioNetworkUnspecified}})
	if string(release) != string(want) {
		t.Fatalf("E-RABtoReleaseListHOCmd = % X, want % X", release, want)
	}

	ue.Lock()
	defer ue.Unlock()
	if len(ue.HONotAdmittedEBIs) != 1 || ue.HONotAdmittedEBIs[0] != 7 {
		t.Fatalf("HONotAdmittedEBIs = %v, want [7]", ue.HONotAdmittedEBIs)
	}
	if ue.HOState != uecontext.HOStateExecuting {
		t.Fatalf("HOState = %d, want executing", ue.HOState)
	}
}

func assertPreparationFailed(t *testing.T, srcCh, tgtCh chan []byte, ue *uecontext.Context) {
	t.Helper()
	raw, ok := waitMsg(srcCh, 200*time.Millisecond)
	if !ok {
		t.Fatal("no Handover Preparation Failure to source")
	}
	if decodePDUType(raw) != pdu.PDUTypeUnsuccessfulOutcome || decodeProcCode(raw) != pdu.ProcHandoverPreparation {
		t.Fatalf("expected Handover Preparation Failure, got type %d proc %d", decodePDUType(raw), decodeProcCode(raw))
	}
	raw, ok = waitMsg(tgtCh, 200*time.Millisecond)
	if !ok {
		t.Fatal("target UE context not released")
	}
	if decodeProcCode(raw) != pdu.ProcUEContextRelease {
		t.Fatalf("expected UE Context Release Command to target, got proc %d", decodeProcCode(raw))
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.HOState != uecontext.HOStateNone || ue.HORequestedEBIs != nil || ue.HOAdmittedBearers != nil {
		t.Fatalf("HO state not cleared: state=%d requested=%v admitted=%v", ue.HOState, ue.HORequestedEBIs, ue.HOAdmittedBearers)
	}
	if ue.ENBGlobalID != srcAddr {
		t.Fatalf("UE moved off source eNB: %q", ue.ENBGlobalID)
	}
}

func TestHandoverRequestAck_DefaultBearerNotAdmittedFailsPreparation(t *testing.T) {
	srv, srcCh, tgtCh := setupTwoENBServer(newMBRMock(nil))
	ue := makeMultiBearerHOUE(srv)
	startMultiBearerHO(t, srv, tgtCh, ue)

	srv.handleHandoverRequestAck(tgtAddr, &pdu.PDU{}, hoRequestAckIEs(ue.MMEUES1APID, buildERABAdmittedListMulti(
		admittedTestItem{ebi: 6, teid: 0xBEEF0006},
		admittedTestItem{ebi: 7, teid: 0xBEEF0007},
	)))

	assertPreparationFailed(t, srcCh, tgtCh, ue)
}

func TestHandoverRequestAck_UnofferedERABFailsPreparation(t *testing.T) {
	srv, srcCh, tgtCh := setupTwoENBServer(newMBRMock(nil))
	ue := makeMultiBearerHOUE(srv)
	startMultiBearerHO(t, srv, tgtCh, ue)

	srv.handleHandoverRequestAck(tgtAddr, &pdu.PDU{}, hoRequestAckIEs(ue.MMEUES1APID, buildERABAdmittedListMulti(
		admittedTestItem{ebi: 5, teid: 0xBEEF0005},
		admittedTestItem{ebi: 9, teid: 0xBEEF0009},
	)))

	assertPreparationFailed(t, srcCh, tgtCh, ue)
}

func TestDecodeERABAdmittedListAll_MultiItemWithForwardingTunnels(t *testing.T) {
	got, err := decodeERABAdmittedListAll(buildERABAdmittedListMulti(
		admittedTestItem{ebi: 5, teid: 0x01010101, withDLForward: true},
		admittedTestItem{ebi: 6, teid: 0x02020202},
		admittedTestItem{ebi: 7, teid: 0x03030303, withDLForward: true},
	))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("decoded %d items, want 3", len(got))
	}
	for i, want := range []struct {
		ebi  uint8
		teid uint32
	}{{5, 0x01010101}, {6, 0x02020202}, {7, 0x03030303}} {
		if got[i].EBI != want.ebi || got[i].ENBU_TEID != want.teid || !got[i].ENBU_IP.Equal(mbTargetIP) {
			t.Fatalf("item %d = %+v, want EBI %d TEID %#x IP %v", i, got[i], want.ebi, want.teid, mbTargetIP)
		}
	}
}

func TestClassifyHOAdmittedBearers(t *testing.T) {
	ok := func(ebi uint8) uecontext.HOTargetBearer {
		return uecontext.HOTargetBearer{EBI: ebi, ENBU_TEID: 0x100 + uint32(ebi), ENBU_IP: mbTargetIP}
	}
	cases := []struct {
		name        string
		admitted    []uecontext.HOTargetBearer
		wantErr     bool
		notAdmitted []uint8
	}{
		{"all admitted", []uecontext.HOTargetBearer{ok(5), ok(6), ok(7)}, false, nil},
		{"dedicated not admitted", []uecontext.HOTargetBearer{ok(5), ok(6)}, false, []uint8{7}},
		{"default not admitted", []uecontext.HOTargetBearer{ok(6), ok(7)}, true, nil},
		{"duplicate", []uecontext.HOTargetBearer{ok(5), ok(5)}, true, nil},
		{"not offered", []uecontext.HOTargetBearer{ok(5), ok(8)}, true, nil},
		{"missing endpoint", []uecontext.HOTargetBearer{ok(5), {EBI: 6}}, true, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			notAdmitted, primary, err := classifyHOAdmittedBearers([]uint8{6, 7, 5}, tc.admitted, 5)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if primary.EBI != 5 {
				t.Fatalf("primary EBI = %d", primary.EBI)
			}
			if len(notAdmitted) != len(tc.notAdmitted) {
				t.Fatalf("notAdmitted = %v, want %v", notAdmitted, tc.notAdmitted)
			}
			for i := range notAdmitted {
				if notAdmitted[i] != tc.notAdmitted[i] {
					t.Fatalf("notAdmitted = %v, want %v", notAdmitted, tc.notAdmitted)
				}
			}
		})
	}
}
