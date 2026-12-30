// Package uecontext manages the per-UE EMM state machine and security context.
package uecontext

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/plmn"
)

type S1BindingState uint8

// SMSRegistrationState is per UE: enabling SGd at node level does not
// register every subscriber for SMS in MME.
type SMSRegistrationState string

// SGsUEState is the per-UE SGs association state (TS 29.118 §4.3.3). It is
// independent of EMMState/ECMState and of SMSRegistrationState: SGs covers
// CS Fallback and/or SMS over SGs, SMSRegistrationState covers SMS over
// SGd, and a UE can be registered on neither, either, or (when both
// interfaces are enabled) both at once - sms.preferred_transport picks
// between them for outbound MO SMS. A VLR-side rejection (or an SGs LU
// timing out) only ever moves this state back to SGsUENull; it must never
// fail or roll back the EPS attach/TAU that triggered it.
type SGsUEState string

const (
	SGsUENull              SGsUEState = "SGs-NULL"
	SGsUELAUpdateRequested SGsUEState = "LA-UPDATE-REQUESTED"
	SGsUEAssociated        SGsUEState = "SGs-ASSOCIATED"
)

// LogicalPGWInterface reserves the S5/S8 decision for the roaming integration
// phase. Phase 1 does not use it to select a gateway or create a session.
type LogicalPGWInterface string

const (
	LogicalPGWInterfaceS5 LogicalPGWInterface = "S5"
	LogicalPGWInterfaceS8 LogicalPGWInterface = "S8"
)

// RoamingState is a future integration boundary. Its fields are intentionally
// not populated by current attach, S6a, or S11 paths.
type RoamingState struct {
	HPLMN                 plmn.PLMN
	ServingPLMN           plmn.PLMN
	ServingTAI            *emm.TAI
	IsRoaming             bool
	RoamingAllowed        bool
	RoamingDecisionSource string
	SelectedHSSRealm      string
	SelectedHSSHost       string
	HSSRealmSource        string // "configured" or "generated"; home uses "local"
	LogicalPGWInterface   LogicalPGWInterface
}

const (
	SMSRegistrationNotRequested SMSRegistrationState = "not-requested"
	SMSRegistrationPending      SMSRegistrationState = "pending"
	SMSRegistrationRegistered   SMSRegistrationState = "registered"
	SMSRegistrationRejected     SMSRegistrationState = "rejected"
	SMSRegistrationRemoved      SMSRegistrationState = "removed"
)

const (
	S1BindingReleased S1BindingState = iota
	S1BindingActive
	S1BindingReleasePending
)

func (s S1BindingState) String() string {
	switch s {
	case S1BindingReleased:
		return "S1_RELEASED"
	case S1BindingActive:
		return "S1_ACTIVE"
	case S1BindingReleasePending:
		return "S1_RELEASE_PENDING"
	default:
		return "S1_UNKNOWN"
	}
}

type DDNPagingStatus string

const (
	DDNPagingPending          DDNPagingStatus = "pending"
	DDNPagingPagingSent       DDNPagingStatus = "paging-sent"
	DDNPagingServiceRequest   DDNPagingStatus = "service-request-received"
	DDNPagingResumeInProgress DDNPagingStatus = "resume-in-progress"
	DDNPagingCompleted        DDNPagingStatus = "completed"
	DDNPagingTimedOut         DDNPagingStatus = "timed-out"
	DDNPagingFailed           DDNPagingStatus = "failed"

	// DDNPagingDeferred: DDN accepted while the S1 release is in progress
	// (S-GW already idle after Release Access Bearers); paging starts once the
	// UE is ECM-IDLE.
	DDNPagingDeferred DDNPagingStatus = "deferred-until-idle"
)

// SGsPagingContext tracks one outstanding SGsAP-PAGING-REQUEST from the VLR
// until it is completed by an SGsAP-SERVICE-REQUEST (TS 29.118 §5.1.3).
type SGsPagingContext struct {
	VLRName          string
	ServiceIndicator uint8 // sgsap.ServiceIndicator value: 1=CS call, 2=SMS
	StartedAt        time.Time
}

// SGsPendingDetachAccept holds an already-encoded (integrity-protected and
// ciphered) Detach Accept, held back while the MME waits for an
// SGsAP-IMSI-DETACH-ACK before confirming an IMSI or combined EPS/IMSI
// detach to the UE (TS 29.118 §5.5.2.2).
type SGsPendingDetachAccept struct {
	MMEUEID uint32
	ENBUEID uint32
	ENBAddr string
	Payload []byte
}

type DDNPagingTransaction struct {
	ID                 string
	SourcePeer         string
	MMEControlTEID     uint32
	OriginalSequence   uint32
	InitialBearerEBI   uint8
	ARPRaw             uint8
	FirstDDNAt         time.Time
	LastDDNAt          time.Time
	PagingAttemptCount uint8
	LastPagingAt       time.Time
	Status             DDNPagingStatus
	BindingGeneration  uint64
	LastAckCause       uint8
	FailureCause       uint8
	FailureReason      string
	JoinedBearers      map[uint8]struct{}
	DedupKeys          map[string]time.Time
}

type RABRSessionResult string

const (
	RABRSessionPending               RABRSessionResult = "pending"
	RABRSessionAccepted              RABRSessionResult = "accepted"
	RABRSessionContextNotFound       RABRSessionResult = "context-not-found"
	RABRSessionTimedOut              RABRSessionResult = "timed-out"
	RABRSessionLocalValidationFailed RABRSessionResult = "local-validation-failed"
	RABRSessionPeerError             RABRSessionResult = "peer-error"
)

type S1ReleaseRABRSession struct {
	Key                        string
	APN                        string
	DefaultEBI                 uint8
	MMES11TEID                 uint32
	SGWS11TEID                 uint32
	SGWS11Addr                 string
	SessionState               string
	LastSuccessfulS11Procedure string
	Sequence                   uint32
	SentAt                     time.Time
	ResponseAt                 time.Time
	ResponseHeaderTEID         uint32
	Cause                      uint8
	Result                     RABRSessionResult
}

type S1ReleaseRABRTransaction struct {
	ID            string
	StartedAt     time.Time
	ReleaseCause  string
	CommandSent   bool
	PolicyApplied string
	Sessions      map[string]*S1ReleaseRABRSession
}

// ObsoleteS1BindingRelease records a replaced logical S1 connection while a
// newer binding is authoritative. Several of these can be outstanding for the
// same UE at once — a UE that reconnects faster than the eNB acknowledges a
// prior release leaves each superseded binding pending its own Release
// Complete. None of them may ever drive ECM/RABR state for the replacement
// binding.
type ObsoleteS1BindingRelease struct {
	MMEUES1APID       uint32
	ENBS1APID         uint32
	ENBAddr           string
	BindingGeneration uint64
	CleanupGeneration uint64
	Deadline          time.Time
}

// Context holds all runtime state for a single attached UE.
// It is protected by mu; all fields must be accessed under mu.
type Context struct {
	mu sync.Mutex

	// S1AP identifiers
	MMEUES1APID         uint32
	ENBS1APID           uint32
	ENBGlobalID         string // serialised GlobalENBID
	S1BindingGeneration uint64
	S1BindingState      S1BindingState
	ObsoleteS1Releases  []*ObsoleteS1BindingRelease

	// S1 release in progress for the previous access context. Kept separate
	// from the current ENBS1APID so a fast Service Request can rebind the UE
	// before the old UE Context Release Complete arrives.
	S1ReleasePending    bool
	S1ReleaseENBID      uint32
	S1ReleaseENBAddr    string
	S1ReleaseGeneration uint64
	S1ReleaseCauseGroup uint8
	S1ReleaseCauseValue uint8
	// IdleTAUReleaseAfterComplete defers release of an InitialUE-originated,
	// inactive TAU connection while a GUTI reallocation waits for TAU Complete.
	IdleTAUReleaseAfterComplete bool

	// Identity
	IMSI   string
	IMEI   string
	IMEISV string
	// PendingIdentityType records why an Identity Request was sent. It keeps
	// an equipment response from ever being mistaken for an IMSI.
	PendingIdentityType uint8

	// Roaming is reserved state for the later atomic identity/S6a integration.
	Roaming RoamingState

	// Runtime-only SMS state. Transactions and timers are never restored after
	// restart; normal S6a registration refresh establishes availability again.
	SMSRegistrationState SMSRegistrationState
	SMSRegistrationCause string
	SMSRegistrationAt    time.Time
	// SMSNotReachableFlag is MNRF for SMS in MME (TS 23.272 Annex C): set
	// when an MT SMS was answered absent-user, cleared when the MME tells the
	// HSS the UE is present again (S6a NOR, Alert-Reason UE_PRESENT).
	SMSNotReachableFlag bool

	// Runtime-only SGs association state (TS 29.118 §4.3.3). Never restored
	// after restart: an SGs-ASSOCIATED UE re-establishes the association via
	// its next combined TAU, the same recovery model already used for
	// SMSRegistrationState. SGsVLRName/SGsLAI identify which configured VLR
	// and LAI the association belongs to; SGsRejectCause/SGsRejectAt record
	// the last VLR-side rejection for diagnostics without ever affecting the
	// EPS attach/TAU outcome.
	SGsState        SGsUEState
	SGsVLRName      string
	SGsLAI          *emm.LAI
	SGsRejectCause  uint8
	SGsRejectAt     time.Time
	SGsAssociatedAt time.Time

	// GUTI
	GUTI *emm.GUTI

	// GUTI reallocation state. During TAU/GUTI reallocation, both the old GUTI
	// and pending new GUTI must resolve until TAU Complete commits the change.
	PendingOldGUTI       *emm.GUTI
	PendingGUTI          *emm.GUTI
	GUTIReallocPending   bool
	GUTIReallocRetry     int
	GUTIReallocStartedAt time.Time
	PendingTAUAcceptNAS  []byte

	// EMM state
	EMMState emm.EMMState
	ECMState emm.ECMState

	// Security context
	KASME   []byte
	KNASint []byte
	KNASenc []byte
	IntAlg  uint8 // selected EIA (0,1,2)
	EncAlg  uint8 // selected EEA (0,1,2)
	NASKSI  uint8 // 0..6 valid, 7 means "no key available"

	// NAS COUNTs
	ULNASCount security.NASCount
	DLNASCount security.NASCount

	// Access-stratum security context snapshot used for the next resume ICS.
	// KeNB must remain tied to the UL NAS COUNT that triggered the resume.
	KeNB                   []byte
	KeNBULCount            uint32
	KeNBSnapshotGeneration uint64

	// UE network capability (raw bytes from Attach Request)
	UENetworkCapability []byte
	MSNetworkCapability []byte
	AttachType          uint8
	// RequestedSMSOnly is transient: true when the UE's Attach Request
	// included Additional Update Type = "SMS only" (TS 24.301 §9.9.3.0B).
	// TAU carries this through the request directly instead of storing it
	// here, since (unlike Attach Accept) TAU Accept is built and sent
	// synchronously in the same call chain that decodes the TAU Request.
	RequestedSMSOnly bool

	// UE radio capability (raw S1AP UERadioCapability OCTET STRING).
	UERadioCapability []byte

	// Original unprotected Attach Request NAS PDU, as received in S1AP NAS-PDU.
	InitialAttachRequestNAS []byte

	// Last protected downlink NAS message name, for correlating EMM Status reports.
	LastDownlinkNASMessage string

	// Temporary identity candidate from an unverified Attach Request GUTI.
	// This is diagnostic/collision state only; it is not confirmed identity.
	CandidateGUTI string
	CandidateIMSI string

	// Authentication challenge in flight
	RAND []byte
	XRES []byte
	AUTN []byte
	// AuthResyncAttempts counts consecutive synch failures (EMM cause #21)
	// answered with an HSS re-synchronisation; a further one is rejected
	// (TS 24.301 §5.4.2.7 item e, NOTE 3).
	AuthResyncAttempts uint8
	// PendingAuthRequestNAS is the Authentication Request sent for the
	// challenge in flight, retransmitted on T3460 expiry; AuthRequestRetries
	// counts those retransmissions (TS 24.301 §5.4.2.7 item b).
	PendingAuthRequestNAS []byte
	AuthRequestRetries    uint8

	// Last known TAI
	TAI *emm.TAI
	// IsNBIoT reports whether TAI is configured as NB-IoT-designated (TS
	// 23.401: a Tracking Area never mixes WB-E-UTRAN and NB-IoT cells). Set
	// alongside TAI in applyS1APLocationToUELocked; used to gate
	// Access-Restriction-Data bit 6 (NB-IoT Not Allowed) enforcement.
	IsNBIoT bool
	// LTEMIndicated reports whether the eNB has signalled the LTE-M
	// Indication IE (TS 36.413 §9.2.1.135) for this UE, i.e. it indicated
	// Category M1/M2. Unlike IsNBIoT, this is not known at Initial UE Message
	// time — it only arrives via a later UE Capability Info Indication
	// message, so callers must not assume it is populated at attach time.
	LTEMIndicated bool
	// UECapabilityReported reports whether a UE Capability Info Indication
	// message has been received at all for this UE. The LTE-M Indication IE
	// is presence-based with no corresponding "not LTE-M" signal (TS 36.413
	// §9.2.1.135), so LTEMIndicated==false is ambiguous between "confirmed
	// not LTE-M" and "not yet reported" on its own. Only once
	// UECapabilityReported is true does LTEMIndicated==false become positive
	// evidence — see WBEUTRANExceptLTEMNotAllowed enforcement.
	UECapabilityReported bool

	// Last known E-UTRAN CGI, from every S1AP message that carries one the MME
	// reads (Initial UE Message, Uplink NAS Transport, Path Switch Request,
	// Handover Notify)
	ECGIPLMN [3]byte
	ECGIECI  uint32 // 28-bit E-UTRAN Cell Identifier

	// Subscription data (from HSS via S6a ULR/ULA, and kept current via IDR)
	MSISDN                          string
	APN                             string
	UEAMBRDown                      uint32
	UEAMBRUp                        uint32
	SubscriberAPNs                  []string
	SubscriberAPNConfigs            map[string]SubscriberAPNConfig
	AccessRestrictionData           gateway.AccessRestrictionData
	NetworkAccessMode               gateway.NetworkAccessMode
	SubscribedPeriodicRAUTAUTimer   uint32
	SubscriberStatus                gateway.SubscriberStatus
	OperatorDeterminedBarring       gateway.OperatorDeterminedBarring
	RATFrequencySelectionPriorityID uint32
	SubscriberAPNOIReplacement      string
	MPSPriority                     gateway.MPSPriority
	RegionalSubscriptionZoneCodes   [][]byte

	LastReleaseCause string

	// Attach flow sub-step (0=none; see AttachStep* constants)
	AttachStep    uint8
	PDNRequestPTI uint8 // PTI from ESM PDN Connectivity Request
	ESMContainer  []byte
	PDNRequest    []byte
	PCO           []byte // UE-requested PCO from PDN Connectivity Request
	PGWPCO        []byte // P-GW returned PCO from Create Session Response

	// Attach PDN CONNECTIVITY REQUEST: request type (TS 24.301 §9.9.4.14),
	// the APN if the UE included one, and the ESM information transfer flag.
	PDNRequestType            uint8
	PDNRequestAPN             string
	PDNRequestESMInfoTransfer bool
	PDNRequestPDNType         uint8 // UE-requested PDN type (TS 24.301 §9.9.4.10), 0 if none
	// DefaultAPN is the subscription default APN from the ULA. APN is the
	// APN of the attach PDN connection, which is the UE-requested APN when
	// subscribed.
	DefaultAPN string
	// PGW selected for the attach PDN connection, carried to its PDN context
	// for the Notify-Request decision (TS 23.401 §5.3.2.1 step 25).
	AttachSelectedPGW     net.IP
	AttachSelectedPGWHost string
	AttachPGWFromHSS      bool

	// SubscriberToBeRestoredInHSS: an HSS answered a Notify-Request with
	// DIAMETER_ERROR_UNKNOWN_SERVING_NODE (TS 29.272 §5.2.5.1.2).
	SubscriberToBeRestoredInHSS bool

	// S11 GTPv2-C bearer state (populated after CSRsp)
	LocalS11TEID              uint32
	SGWAddress                string
	SGWC_TEID                 uint32
	SGWC_IP                   net.IP
	SGWU_TEID                 uint32
	SGWU_IP                   net.IP
	ENBU_TEID                 uint32 // from ICS Response
	ENBU_IP                   net.IP
	DefaultEBI                uint8
	UEIPv4                    net.IP
	UEIPv6                    net.IP // attach PDN IPv6 prefix and interface identifier (PAA)
	PDNs                      map[string]*PDNContext
	PendingPDN                *PDNContext
	DedicatedBearers          map[uint8]*DedicatedBearerContext
	PendingBearerTransactions map[string]*DedicatedBearerTransaction
	PendingERABProcedures     map[string]*PendingERABProcedure
	EBIReservations           map[uint8]EBIReservation

	// Handover security state (TS 33.401 §7.2.8)
	NH  []byte // 32-byte Next Hop key; nil until first ICS sent
	NCC uint8  // Next hop Chaining Counter 0..7

	// Short debug watch after successful ICS to catch post-restore mutations.
	PostICSDebugUntil      time.Time
	PostICSDebugGeneration uint64

	// S1 handover state (transient, not persisted to DB)
	HOState             HOState
	HOSrcENBAddr        string // source eNB remote addr (preserved during HO)
	HOSrcENBS1APID      uint32 // source eNB UE S1AP ID (preserved during HO)
	HOTargetENBAddr     string
	HOTargetENBUEID     uint32
	HOTargetENBU_TEID   uint32 // from E-RABAdmittedList
	HOTargetENBU_IP     net.IP
	HOSrcToTgtContainer []byte           // forwarded opaquely to target eNB
	HORequestedEBIs     []uint8          // E-RABs offered to the target eNB in Handover Request
	HOAdmittedBearers   []HOTargetBearer // per-E-RAB target eNB S1-U from E-RABAdmittedList
	HONotAdmittedEBIs   []uint8          // offered but not admitted by the target eNB

	// S10 inter-MME TAU transient state (cleared after Context Acknowledge is sent)
	S10OldMMEAddr string // old MME UDP addr ("ip:port") for sending Context Acknowledge
	S10OldMMETEID uint32 // old MME's S10 local TEID (goes in CTX-Ack header)

	// Paging state
	PagingAttempts   uint8 // 0 = not paging; >0 = paging cycle active
	PagingCNDomain   uint8 // CN Domain sent in the S1AP Paging PDU: 0=ps, 1=cs
	DDNPaging        *DDNPagingTransaction
	DefaultPagingDRX uint8
	S1ReleaseRABR    *S1ReleaseRABRTransaction

	// SGsPendingPaging records an outstanding SGsAP-PAGING-REQUEST from the
	// VLR (TS 29.118 §5.1) while the MME pages the UE or waits for an
	// already-connected UE's SGsAP-SERVICE-REQUEST. ServiceIndicator mirrors
	// sgsap.ServiceIndicator's numeric value; this package intentionally
	// does not import internal/sgsap.
	SGsPendingPaging *SGsPagingContext

	// SGsPendingDetachAccept holds a Detach Accept withheld pending
	// SGsAP-IMSI-DETACH-ACK; see the type's doc comment.
	SGsPendingDetachAccept *SGsPendingDetachAccept

	// SGsLUWaiter runs once when the pending SGs Location Update ends
	// (accept, reject or Ts6-1 expiry). The Attach Accept waits on it: the
	// MME must know the LU outcome before answering the UE (TS 29.118
	// §5.2.2.3).
	SGsLUWaiter func()
	// SGsLUFailCause is the EMM cause for an "EPS services only" result
	// after the last Location Update failed (TS 29.118 §5.2.2.4/§5.2.2.5,
	// TS 24.301 §5.5.1.3.4.3); 0 when there is none.
	SGsLUFailCause uint8
	// AttachSGsLUDone marks that this attach's Location Update has been
	// started or ruled out, so the deferred Attach Accept does not restart it.
	AttachSGsLUDone bool
	// TMSIReallocRetry counts T3450 retransmissions of a TAU Accept that
	// carries a VLR TMSI without a new GUTI (TS 24.301 §5.5.3.3.4.2).
	TMSIReallocRetry int

	// DetachS1ReleasePending is set when a UE-initiated detach still owes the
	// eNB a UE Context Release (TS 36.413 §8.3.3). While set, a Delete Session
	// Response must not remove the context: the eNB's Release Complete (or
	// the TimerDetachS1Release guard) finalizes it instead.
	DetachS1ReleasePending bool

	// NetworkDetachPending is set while a network-initiated Detach Request
	// waits for the UE's Detach Accept under T3422 (TS 24.301 §5.5.2.3);
	// NetworkDetachRetry counts its retransmissions.
	NetworkDetachPending bool
	NetworkDetachRetry   int

	// SGsPendingNewTMSI holds a VLR-assigned TMSI (from SGsAP-LOCATION-
	// UPDATE-ACCEPT's optional Mobile identity IE) awaiting relay to the UE
	// via the next Attach/TAU Accept (TS 29.118 §5.2.2.3). Once included in
	// an outgoing Accept it moves to SGsSentNewTMSI, which
	// completeSGsTMSIReallocation clears once SGsAP-TMSI-REALLOCATION-
	// COMPLETE has been sent for it.
	SGsPendingNewTMSI *uint32
	SGsSentNewTMSI    *uint32

	// Active timers
	timers map[string]*time.Timer

	// countedAttached is set while metrics.AttachedUEs includes this context.
	countedAttached bool

	// MME-side reachability state. These fields are protected by mu; generations
	// make a queued time.AfterFunc harmless after refresh, removal, or ID reuse.
	ReachabilityState                string
	MobileReachableGeneration        uint64
	MobileReachableDeadline          time.Time
	MobileReachableTimerActive       bool
	ImplicitDetachGeneration         uint64
	ImplicitDetachDeadline           time.Time
	ImplicitDetachTimerActive        bool
	LastReachabilityRefresh          time.Time
	LastReachabilityReason           string
	ImplicitDetachCleanupStarted     bool
	ImplicitDetachCleanupGeneration  uint64
	ImplicitDetachCleanupDeadline    time.Time
	ImplicitDetachCleanupTimerActive bool

	// Created / last updated
	CreatedAt time.Time
	UpdatedAt time.Time
}

type SubscriberAPNConfig struct {
	ContextIdentifier       uint32
	ServiceSelection        string
	MIPHomeAgentAddresses   []net.IP
	MIPHomeAgentHost        string
	MIPHomeAgentRealm       string
	APNOIReplacement        string
	PDNGWAllocationType     *int32
	PDNType                 uint8
	PDNTypePolicy           uint8
	QCI                     uint8
	ARPPriority             uint8
	PreemptionCapability    bool
	PreemptionVulnerability bool
	APNAMBRDown             uint32
	APNAMBRUp               uint32
}

type PDNContext struct {
	APN                     string
	SelectedPGW             net.IP
	PGWSelectionSource      string
	SelectedPGWHost         string // PGW FQDN when selection gave one (DNS target, MIP-Home-Agent-Host)
	PGWFromHSS              bool   // PGW was the HSS-provided one (MIP6-Agent-Info)
	PGWIdentityNotified     bool   // Notify-Request with the PGW identity already decided for this PDN
	LogicalPGWInterface     LogicalPGWInterface
	PGWHPLMN                plmn.PLMN
	APNOIReplacement        string
	ProcedureTransactionID  uint8
	DisconnectPTI           uint8
	RequestType             uint8 // PDN CONNECTIVITY REQUEST request type (TS 24.301 §9.9.4.14); "handover" → HI on S11 CSR and MBR
	PDNType                 uint8
	RequestedPDNType        uint8
	SubscribedPDNType       uint8
	SubscribedPDNTypePolicy uint8
	NetworkPDNType          uint8
	DefaultEBI              uint8
	QCI                     uint8
	ARPPriority             uint8
	PreemptionCapability    bool
	PreemptionVulnerability bool
	// APN AMBR is retained with the PDN so that every access-side encoding
	// uses the same subscribed policy as the S11 Create Session request.
	APNAMBRDown  uint32
	APNAMBRUp    uint32
	LocalS11TEID uint32
	SGWAddress   string
	SGWC_TEID    uint32
	SGWC_IP      net.IP
	SGWU_TEID    uint32
	SGWU_IP      net.IP
	ENBU_TEID    uint32
	ENBU_IP      net.IP
	UEIPv4       net.IP
	UEIPv6       net.IP // IPv6 prefix and interface identifier from the PAA
	UEPCO        []byte
	PGWPCO       []byte
	// InitialERABAggregationPending holds the already protected IMS default
	// bearer activation briefly while a linked Create Bearer Request can join
	// the same initial E-RAB Setup procedure.
	InitialERABAggregationPending bool
	InitialERABActivationNAS      []byte
	// InitialERABAggregationGeneration invalidates a timer callback after the
	// staged activation has been aggregated, sent as fallback, or superseded.
	InitialERABAggregationGeneration uint64
	// ActivationNAS and the T3485 fields retain the exact network-initiated
	// activation PDU until the UE accepts, rejects, or the procedure aborts.
	ActivationNAS             []byte
	ActivationPlainNAS        []byte
	ActivationRetryCount      uint8
	ActivationTimerGeneration uint64
	ActivationTimerActive     bool
	ActivationTimedOut        bool
	NASAccepted               bool
	ERABEstablished           bool
	ModifyBearerSent          bool
	ModifyBearerAccepted      bool
	ModifyBearerFailed        bool
	ModifyBearerDeferred      bool
	ModifyBearerFallbackSent  bool
	ModifyBearerRetryAttempts uint8
	DisconnectRequested       bool
	DisconnectNASAccepted     bool
	// DisconnectByNetwork marks an MME-requested PDN disconnection: the
	// session is deleted without waiting for the UE's Deactivate Accept.
	DisconnectByNetwork        bool
	State                      string
	SessionCreatedAt           time.Time
	LastSuccessfulS11Procedure string
}

type CreateBearerState string

const (
	CreateBearerReceived       CreateBearerState = "received"
	CreateBearerWaitingForUE   CreateBearerState = "waiting_for_ue"
	CreateBearerWaitingForLink CreateBearerState = "waiting_for_linked_bearer"
	CreateBearerPaging         CreateBearerState = "paging"
	CreateBearerActivatingNAS  CreateBearerState = "activating_nas"
	CreateBearerSettingUpERAB  CreateBearerState = "setting_up_erab"
	CreateBearerWaitingResults CreateBearerState = "waiting_results"
	CreateBearerCleaningUpERAB CreateBearerState = "cleaning_up_erab"
	CreateBearerCompleted      CreateBearerState = "completed"
	CreateBearerFailed         CreateBearerState = "failed"
	CreateBearerTimedOut       CreateBearerState = "timed_out"
)

type EBIReservation struct {
	EBI           uint8
	TransactionID string
	ReservedAt    time.Time
}

type DedicatedBearerContext struct {
	TransactionID string
	RequestedEBI  uint8
	AssignedEBI   uint8
	LinkedEBI     uint8
	PTI           uint8
	// LegacyTransactionIdentifier is retained for the optional TS 24.301
	// Transaction identifier IE while this network-initiated procedure lives.
	LegacyTransactionIdentifier uint8

	QCI       uint8
	ARP       uint8
	BearerQoS []byte
	TFT       []byte
	PCO       []byte

	SGWS1UTEID uint32
	SGWS1UIP   net.IP
	ENBS1UTEID uint32
	ENBS1UIP   net.IP

	NASAccepted     bool
	NASRejected     bool
	ERABEstablished bool
	ERABFailed      bool
	// ActivationNAS is the protected NAS PDU that was actually delivered in
	// the E-RAB Setup. T3485 retransmits this stable procedure payload.
	ActivationNAS             []byte
	ActivationRetryCount      uint8
	ActivationTimerGeneration uint64
	ActivationTimerActive     bool
	ActivationTimedOut        bool

	State        string
	FailureCause uint8

	// RAN/NAS Cause (TS 29.274 §8.103) behind a failed activation: protocol
	// type 1 (S1AP, CauseType = S1AP cause group) or 3 (ESM); 0 when unknown.
	RANNASCauseProtocol uint8
	RANNASCauseType     uint8
	RANNASCauseValue    uint8
}

type DedicatedBearerTransaction struct {
	ID             string
	Kind           string
	PeerAddress    string
	LocalTEID      uint32
	SequenceNum    uint32
	LinkedEBI      uint8
	EBIs           []uint8
	Fingerprint    string
	Bearers        map[uint8]*DedicatedBearerContext
	ResponseCause  uint8
	CreateState    CreateBearerState
	State          string
	CreatedAt      time.Time
	PagingAt       time.Time
	Deadline       time.Time
	PagingAttempts uint8
	responseSent   atomic.Bool
}

func (t *DedicatedBearerTransaction) TryMarkResponseSent() bool {
	if t == nil {
		return false
	}
	return t.responseSent.CompareAndSwap(false, true)
}

type PendingERABProcedure struct {
	TransactionID       string
	ProcedureKind       string
	ExpectedEBIs        map[uint8]struct{}
	S1BindingGeneration uint64
	CreatedAt           time.Time
	Deadline            time.Time
}

// NewContext creates a new UE context with an MME UE S1AP ID.
func NewContext(mmeID uint32) *Context {
	return &Context{
		MMEUES1APID:               mmeID,
		SMSRegistrationState:      SMSRegistrationNotRequested,
		SGsState:                  SGsUENull,
		EMMState:                  emm.StateDeregistered,
		ECMState:                  emm.ECMIdle,
		PDNs:                      make(map[string]*PDNContext),
		DedicatedBearers:          make(map[uint8]*DedicatedBearerContext),
		PendingBearerTransactions: make(map[string]*DedicatedBearerTransaction),
		PendingERABProcedures:     make(map[string]*PendingERABProcedure),
		EBIReservations:           make(map[uint8]EBIReservation),
		timers:                    make(map[string]*time.Timer),
		CreatedAt:                 time.Now(),
		UpdatedAt:                 time.Now(),
		NASKSI:                    0x07,
		ReachabilityState:         "reachable",
	}
}

// Lock acquires the context mutex.
func (c *Context) Lock() { c.mu.Lock() }

// Unlock releases the context mutex.
func (c *Context) Unlock() { c.mu.Unlock() }

// AddObsoleteS1Release records a superseded S1 binding pending its own
// Release Complete from the eNB. Callers must hold the context lock.
func (c *Context) AddObsoleteS1Release(rel *ObsoleteS1BindingRelease) {
	c.ObsoleteS1Releases = append(c.ObsoleteS1Releases, rel)
}

// FindObsoleteS1Release returns the first obsolete binding satisfying match,
// without removing it. Callers must hold the context lock.
func (c *Context) FindObsoleteS1Release(match func(*ObsoleteS1BindingRelease) bool) *ObsoleteS1BindingRelease {
	for _, rel := range c.ObsoleteS1Releases {
		if match(rel) {
			return rel
		}
	}
	return nil
}

// TakeObsoleteS1Release removes and returns the first obsolete binding
// satisfying match, if any. Callers must hold the context lock.
func (c *Context) TakeObsoleteS1Release(match func(*ObsoleteS1BindingRelease) bool) *ObsoleteS1BindingRelease {
	for i, rel := range c.ObsoleteS1Releases {
		if match(rel) {
			c.ObsoleteS1Releases = append(c.ObsoleteS1Releases[:i], c.ObsoleteS1Releases[i+1:]...)
			return rel
		}
	}
	return nil
}

// SetEMMState transitions the EMM state.
func (c *Context) SetEMMState(s emm.EMMState) {
	c.EMMState = s
	c.UpdatedAt = time.Now()
}

// SetECMState transitions the ECM state.
func (c *Context) SetECMState(s emm.ECMState) {
	c.ECMState = s
	c.UpdatedAt = time.Now()
}

// LPPSupported reports whether the UE's most recently received UE Network
// Capability indicated support for LPP (TS 24.301 §9.9.3.34, octet 7 bit 4).
// It returns false if no UE network capability has been received yet or it
// fails to decode.
func (c *Context) LPPSupported() bool {
	cap, err := emm.DecodeUENetworkCapability(c.UENetworkCapability)
	if err != nil {
		return false
	}
	return cap.LPP
}

// DCNRSupported reports whether the UE declared support for dual
// connectivity with NR (EN-DC) in its UE Network Capability (TS 24.301
// §9.9.3.34, octet 9 bit 5). Returns false if no capability has been
// received yet or it fails to decode.
func (c *Context) DCNRSupported() bool {
	cap, err := emm.DecodeUENetworkCapability(c.UENetworkCapability)
	if err != nil {
		return false
	}
	return cap.DCNR
}

// LTEAccessRestricted reports whether the HSS has barred this subscriber from
// (wideband) E-UTRAN via Access-Restriction-Data bit 4 (TS 29.272 §7.3.31).
func (c *Context) LTEAccessRestricted() bool {
	return c.AccessRestrictionData.WBEUTRANNotAllowed()
}

// NBIoTAccessRestricted reports whether this UE is attaching via an
// NB-IoT-designated TAI (IsNBIoT, set from config per TS 23.401) while the
// HSS has barred NB-IoT via Access-Restriction-Data bit 6 (TS 29.272
// §7.3.31). IsNBIoT is always known by the time this is evaluated — TAI
// arrives in the Initial UE Message, before NAS attach processing.
func (c *Context) NBIoTAccessRestricted() bool {
	return c.IsNBIoT && c.AccessRestrictionData.NBIoTNotAllowed()
}

// LTEMAccessRestricted reports whether this UE has been confirmed as LTE-M
// (LTEMIndicated, from the eNB's TS 36.413 §9.2.1.135 LTE-M Indication IE)
// while the HSS has barred LTE-M via Access-Restriction-Data bit 11. Safe to
// call before LTEMIndicated is known: it defaults to false, so this simply
// reports no violation until positive evidence of LTE-M arrives.
func (c *Context) LTEMAccessRestricted() bool {
	return c.LTEMIndicated && c.AccessRestrictionData.LTEMNotAllowed()
}

// WBEUTRANExceptLTEMAccessRestricted reports whether this UE has been
// confirmed as NOT LTE-M while the HSS requires LTE-M-only WB-E-UTRAN access
// via Access-Restriction-Data bit 12. Unlike LTEMAccessRestricted, "not
// LTE-M" cannot be assumed from a zero value — the LTE-M Indication IE has no
// negative counterpart (see UECapabilityReported) — so this only reports a
// violation once a UE Capability Info Indication has actually been received
// without it.
func (c *Context) WBEUTRANExceptLTEMAccessRestricted() bool {
	return c.UECapabilityReported && !c.LTEMIndicated && c.AccessRestrictionData.WBEUTRANExceptLTEMNotAllowed()
}

// Barred reports whether the HSS has withdrawn service from this subscriber
// (TS 29.272 Subscriber-Status = OPERATOR_DETERMINED_BARRING).
func (c *Context) Barred() bool {
	return c.SubscriberStatus.Barred()
}

// PSOnlySubscription reports whether the HSS provisioned this subscriber
// with no CS subscription at all (TS 29.272 Network-Access-Mode =
// ONLY_PACKET). Per TS 23.272 Annex C.8.1 the MME shall not establish any
// SGs association for such a subscriber.
func (c *Context) PSOnlySubscription() bool {
	return c.NetworkAccessMode.PSOnly()
}

// StoreAuthChallenge stores the AKA vectors for the pending authentication.
func (c *Context) StoreAuthChallenge(rand, xres, autn, kasme []byte) {
	c.RAND = rand
	c.XRES = xres
	c.AUTN = autn
	c.KASME = kasme
	if c.NASKSI < 6 {
		c.NASKSI++
	} else {
		c.NASKSI = 0
	}
	c.UpdatedAt = time.Now()
}

// ActivateSecurityContext derives NAS keys from KASME and stores them.
func (c *Context) ActivateSecurityContext(intAlg, encAlg uint8) error {
	knasInt, knasEnc, err := security.DeriveNASKeys(c.KASME, intAlg, encAlg)
	if err != nil {
		return err
	}
	c.KNASint = knasInt
	c.KNASenc = knasEnc
	c.IntAlg = intAlg
	c.EncAlg = encAlg
	c.UpdatedAt = time.Now()
	return nil
}

// IncrementULCount increments the uplink NAS COUNT and returns the new value.
func (c *Context) IncrementULCount() uint32 {
	c.ULNASCount.Increment()
	return uint32(c.ULNASCount)
}

// IncrementDLCount increments the downlink NAS COUNT and returns the new value.
func (c *Context) IncrementDLCount() uint32 {
	c.DLNASCount.Increment()
	return uint32(c.DLNASCount)
}

// StartTimer starts a named NAS timer. If the timer already exists it is cancelled first.
func (c *Context) StartTimer(name string, d time.Duration, f func()) {
	if t, ok := c.timers[name]; ok {
		t.Stop()
	}
	c.timers[name] = time.AfterFunc(d, f)
}

// StopTimer cancels a named NAS timer.
func (c *Context) StopTimer(name string) {
	if t, ok := c.timers[name]; ok {
		t.Stop()
		delete(c.timers, name)
	}
}

// StopAllTimers cancels all active NAS timers.
func (c *Context) StopAllTimers() {
	for name, t := range c.timers {
		t.Stop()
		delete(c.timers, name)
	}
}

// CancelActivationTimers invalidates every network-initiated ESM activation
// callback before terminal UE or PDN state is removed. The caller must hold
// c.Lock(); this complements StopAllTimers because an AfterFunc callback may
// already be queued when its timer is stopped.
func (c *Context) CancelActivationTimers() {
	for _, pdn := range c.PDNs {
		if pdn == nil {
			continue
		}
		pdn.ActivationTimerActive = false
		pdn.ActivationTimerGeneration++
		c.StopTimer(fmt.Sprintf("T3485:%d", pdn.DefaultEBI))
	}
	for _, proc := range c.DedicatedBearers {
		if proc == nil {
			continue
		}
		proc.ActivationTimerActive = false
		proc.ActivationTimerGeneration++
		c.StopTimer(fmt.Sprintf("T3485:%d", proc.AssignedEBI))
	}
	for _, tx := range c.PendingBearerTransactions {
		for _, proc := range tx.Bearers {
			if proc == nil {
				continue
			}
			proc.ActivationTimerActive = false
			proc.ActivationTimerGeneration++
			c.StopTimer(fmt.Sprintf("T3485:%d", proc.AssignedEBI))
		}
	}
}

// HOTargetBearer is one E-RAB admitted by the S1 handover target eNB and its
// downlink S1-U endpoint.
type HOTargetBearer struct {
	EBI       uint8
	ENBU_TEID uint32
	ENBU_IP   net.IP
}

// ClearHOBearerState drops the per-E-RAB S1 handover state. The caller holds
// the context lock.
func (c *Context) ClearHOBearerState() {
	c.HORequestedEBIs = nil
	c.HOAdmittedBearers = nil
	c.HONotAdmittedEBIs = nil
}

// HOState represents the S1 handover preparation/execution state.
type HOState uint8

const (
	HOStateNone      HOState = 0
	HOStatePreparing HOState = 1 // HO Required received, HO Request sent to target
	HOStateExecuting HOState = 2 // HO Command sent, awaiting HO Notify
)

// AttachStep sub-states within EMM-REGISTERED-INITIATED.
const (
	AttachStepNone                     uint8 = 0
	AttachStepWaitingAIA               uint8 = 1  // AIR sent, waiting Authentication-Information-Answer
	AttachStepWaitingAuthResp          uint8 = 2  // Auth Request sent, waiting Auth Response
	AttachStepWaitingSMCCplt           uint8 = 3  // Security Mode Command sent, waiting SMC Complete
	AttachStepWaitingULA               uint8 = 4  // ULR sent, waiting Update-Location-Answer
	AttachStepWaitingCSRsp             uint8 = 5  // CSR sent to S-GW, waiting Create Session Response
	AttachStepWaitingICSResp           uint8 = 6  // ICS Request sent, waiting ICS Response
	AttachStepWaitingAttachCplt        uint8 = 7  // Attach Accept delivered, waiting Attach Complete
	AttachStepWaitingTAUComplete       uint8 = 8  // TAU Accept sent, waiting TAU Complete
	AttachStepWaitingICSRespSR         uint8 = 9  // ICS Request sent for Service Request re-establishment
	AttachStepWaitingICSRespTAU        uint8 = 10 // ICS Request sent for active-flag idle TAU resume
	AttachStepWaitingULAInterMMETAU    uint8 = 11 // ULR sent after inter-MME context import, waiting ULA
	AttachStepWaitingS13ECA            uint8 = 12 // ECR sent, waiting ME-Identity-Check-Answer
	AttachStepWaitingEquipmentIdentity uint8 = 13 // protected Identity Request sent for IMEI/IMEISV
	AttachStepWaitingESMInfo           uint8 = 14 // ESM Information Request sent for the attach PDN (ciphered options)
)

// NAS timer names (3GPP TS 24.301).
const (
	TimerT3410 = "T3410" // Attach timer (15s default)
	TimerT3412 = "T3412" // Periodic TAU timer (stored so StopAllTimers can clean it up)
	TimerT3413 = "T3413" // Paging timer (6s default)
	TimerT3422 = "T3422" // Network-initiated Detach Request timer (6s)
	TimerT3450 = "T3450" // Attach Accept / GUTI reallocation timer (6s)
	TimerT3460 = "T3460" // Authentication Request timer (6s)
	TimerT3470 = "T3470" // Identity Request timer (6s)

	TimerCreateBearerPrefix    = "CreateBearer:"
	TimerUpdateBearerPrefix    = "UpdateBearer:"
	TimerMobileReachable       = "MME-MobileReachable"
	TimerImplicitDetach        = "MME-ImplicitDetach"
	TimerImplicitDetachCleanup = "MME-ImplicitDetachCleanup"
	TimerDetachS1Release       = "MME-DetachS1Release"
)
