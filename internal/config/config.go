package config

import (
	"fmt"
	"net"
	"os"
	"time"

	nastimer "github.com/vectorcore/mme/internal/nas/timer"
	"github.com/vectorcore/mme/internal/plmn"
	"gopkg.in/yaml.v3"
)

type Config struct {
	NF               NFConfig               `yaml:"nf"`
	Diameter         DiameterConfig         `yaml:"diameter"`
	S1AP             S1APConfig             `yaml:"s1ap"`
	S6a              S6aConfig              `yaml:"s6a"`
	S13              S13Config              `yaml:"s13"`
	SGd              SGdConfig              `yaml:"sgd"`
	SGs              SGsConfig              `yaml:"sgs"`
	SMS              SMSConfig              `yaml:"sms"`
	SLg              SLgConfig              `yaml:"slg"`
	SLs              SLsConfig              `yaml:"sls"`
	SBcAP            SBcAPConfig            `yaml:"sbcap"`
	S10              S10Config              `yaml:"s10"`
	S11              S11Config              `yaml:"s11"`
	Paging           PagingConfig           `yaml:"paging"`
	GatewaySelection GatewaySelectionConfig `yaml:"gateway_selection"`
	Database         DatabaseConfig         `yaml:"database"`
	Logging          LoggingConfig          `yaml:"logging"`
	API              APIConfig              `yaml:"api"`
	Security         SecurityConfig         `yaml:"security"`
	NAS              NASConfig              `yaml:"nas"`
	EMMTimers        EMMTimersConfig        `yaml:"emm_timers"`
	Operator         OperatorConfig         `yaml:"operator"`
	Roaming          RoamingConfig          `yaml:"roaming"`
}

// PLMN is the canonical MCC/MNC representation used by roaming configuration.
// It preserves MNC length and leading zeroes rather than converting to numbers.
type PLMN = plmn.PLMN

type RoamingAction string

const (
	RoamingActionAllow RoamingAction = "allow"
	RoamingActionDeny  RoamingAction = "deny"
)

type RoamingConfig struct {
	Enabled   bool                `yaml:"enabled"`
	Policy    RoamingPolicyConfig `yaml:"policy"`
	HSSRoutes []HSSRouteConfig    `yaml:"hss_routes"`
}

type RoamingPolicyConfig struct {
	DefaultAction RoamingAction        `yaml:"default_action"`
	PLMNACL       []RoamingPLMNACLRule `yaml:"plmn_acl"`
}

type RoamingPLMNACLRule struct {
	PLMN   plmn.PLMN     `yaml:"plmn"`
	Action RoamingAction `yaml:"action"`
}

type HSSRouteConfig struct {
	PLMN  plmn.PLMN `yaml:"plmn"`
	Realm string    `yaml:"realm"`
	Host  string    `yaml:"host"`
}

// EMMTimersConfig contains MME-side reachability supervision timers.  T3412
// remains in nas.timers because it is encoded and sent to the UE.
type EMMTimersConfig struct {
	MobileReachableGuardSeconds         int `yaml:"mobile_reachable_guard_seconds"`
	ImplicitDetachSeconds               int `yaml:"implicit_detach_seconds"`
	ImplicitDetachCleanupTimeoutSeconds int `yaml:"implicit_detach_cleanup_timeout_seconds"`
}

type NASConfig struct {
	EPSNetworkFeatureSupport EPSNetworkFeatureSupportConfig `yaml:"eps_network_feature_support"`
	Timers                   NASTimersConfig                `yaml:"timers"`
}

type EPSNetworkFeatureSupportConfig struct {
	IMSVoiceOverPS bool `yaml:"ims_voice_over_ps"`
}

type NASTimersConfig struct {
	T3402 int `yaml:"t3402"`
	T3396 int `yaml:"t3396"`
	T3412 int `yaml:"t3412"`
	T3423 int `yaml:"t3423"`
}

// OperatorConfig holds network identity and NITZ settings pushed to UEs via EMM Information.
type OperatorConfig struct {
	Name struct {
		Full               string `yaml:"full"`
		Short              string `yaml:"short"`
		ShowFull           bool   `yaml:"show_full"`
		ShowShort          bool   `yaml:"show_short"`
		Encoding           string `yaml:"encoding"`
		AddCountryInitials bool   `yaml:"add_country_initials"`
	} `yaml:"name"`
	NITZ struct {
		Enabled                              bool   `yaml:"enabled"`
		Timezone                             string `yaml:"timezone"`
		TimezoneOffsetMinutes                int    `yaml:"timezone_offset_minutes"`
		DaylightSaving                       uint8  `yaml:"daylight_saving"` // 0=none, 1=+1h, 2=+2h
		IncludeLocalTimeZone                 bool   `yaml:"include_local_time_zone"`
		IncludeUniversalTimeAndLocalTimeZone bool   `yaml:"include_universal_time_and_local_time_zone"`
		IncludeDaylightSavingTime            bool   `yaml:"include_daylight_saving_time"`
	} `yaml:"nitz"`
	EMMInformation struct {
		Enabled         bool `yaml:"enabled"`
		SendAfterAttach bool `yaml:"send_after_attach"`
		SendAfterTAU    bool `yaml:"send_after_tau"`
	} `yaml:"emm_information"`
	TAU struct {
		// ReallocateGUTI controls same-MME GUTI reallocation in TAU Accept.
		// The default false avoids forcing TAU Complete for ordinary same-MME TAU.
		ReallocateGUTI bool `yaml:"reallocate_guti"`
	} `yaml:"tau"`
}

// S10Config holds the GTPv2-C S10 interface configuration (MME ↔ MME context transfer).
type S10Config struct {
	Enabled     bool            `yaml:"enabled"`
	BindAddress string          `yaml:"bind_address"` // default "0.0.0.0"
	BindPort    int             `yaml:"bind_port"`    // default 2124
	QoS         QoSConfig       `yaml:"qos"`
	Peers       []PeerMMEConfig `yaml:"peers"`
}

// PeerMMEConfig identifies a remote MME reachable over S10.
type PeerMMEConfig struct {
	Name    string `yaml:"name"`
	MMEC    uint8  `yaml:"mmec"`    // peer MME Code (identifies peer within a pool)
	MMEGI   uint16 `yaml:"mmegi"`   // peer MME Group ID (0 = match any)
	MCC     string `yaml:"mcc"`     // peer PLMN MCC (empty = match local PLMN)
	MNC     string `yaml:"mnc"`     // peer PLMN MNC (empty = match local PLMN)
	Address string `yaml:"address"` // "ip:port" UDP endpoint
}

// S11Config holds the GTPv2-C S11 interface configuration (MME ↔ S-GW).
type S11Config struct {
	BindAddress            string    `yaml:"bind_address"`             // local IP for MME S11 socket
	BindPort               int       `yaml:"bind_port"`                // default 2123
	RecoveryRestartCounter uint8     `yaml:"recovery_restart_counter"` // GTPv2 Restart Counter; persistent mode: first start only
	QoS                    QoSConfig `yaml:"qos"`
	// T3Response is the wait for a response before a request is resent
	// with the same sequence number; N3Requests is how many times it is
	// resent (TS 29.274 §7.6). n3_requests: 0 disables retransmission.
	T3Response time.Duration `yaml:"t3_response"`
	N3Requests int           `yaml:"n3_requests"`
}

type PagingConfig struct {
	DDNEnabled         bool          `yaml:"ddn_enabled"`
	RetryInterval      time.Duration `yaml:"retry_interval"`
	MaxAttempts        uint8         `yaml:"max_attempts"`
	TransactionTimeout time.Duration `yaml:"transaction_timeout"`
}

type GatewaySelectionConfig struct {
	DNS GatewaySelectionDNSConfig `yaml:"dns"`
	SGW GatewaySelectionSGWConfig `yaml:"sgw"`
	PGW GatewaySelectionPGWConfig `yaml:"pgw"`
}

type GatewaySelectionDNSConfig struct {
	Enabled    bool                           `yaml:"enabled"`
	RootDomain string                         `yaml:"root_domain"`
	SGWEnabled bool                           `yaml:"sgw_enabled"`
	PGWEnabled bool                           `yaml:"pgw_enabled"`
	Resolver   GatewaySelectionResolverConfig `yaml:"resolver"`
	Cache      GatewaySelectionCacheConfig    `yaml:"cache"`
}

type GatewaySelectionResolverConfig struct {
	Servers    []string      `yaml:"servers"`
	Timeout    time.Duration `yaml:"timeout"`
	Retries    int           `yaml:"retries"`
	PreferIPv6 bool          `yaml:"prefer_ipv6"`
}

type GatewaySelectionCacheConfig struct {
	Enabled     bool          `yaml:"enabled"`
	MinTTL      time.Duration `yaml:"min_ttl"`
	MaxTTL      time.Duration `yaml:"max_ttl"`
	NegativeTTL time.Duration `yaml:"negative_ttl"`
}

type GatewaySelectionSGWConfig struct {
	SGWAddress string `yaml:"sgw_address"`
}

type GatewaySelectionPGWConfig struct {
	PGWAddress      string `yaml:"pgw_address"`
	PreferS6AStatic bool   `yaml:"prefer_s6a_static"`
	// HandoverRequiresSubscribedPGW rejects a handover PDN connection
	// (request type "handover", non-3GPP access → E-UTRAN) with ESM cause #54
	// when the HSS provided no PDN GW for the APN (TS 23.401 §4.3.8.1,
	// TS 24.301 §6.5.1.6 b). When false, the MME falls back to normal PGW
	// selection and still sends Handover Indication. Leave false until the
	// HSS/AAA reliably provide the Wi-Fi PGW (ULA/IDR MIP6-Agent-Info).
	HandoverRequiresSubscribedPGW bool `yaml:"handover_requires_subscribed_pgw"`
}

type NFConfig struct {
	// Deprecated: Origin-Host and Origin-Realm are set under diameter only.
	// These capture a leftover nf.origin_host/nf.origin_realm so startup can
	// warn about it; nothing else reads them.
	LegacyOriginHost    string    `yaml:"origin_host"`
	LegacyOriginRealm   string    `yaml:"origin_realm"`
	MMEName             string    `yaml:"mme_name"` // optional S1AP MMEname VisibleString
	MCC                 string    `yaml:"mcc"`
	MNC                 string    `yaml:"mnc"`
	MMEGI               uint16    `yaml:"mmegi"`                 // MME Group ID
	MMEC                uint8     `yaml:"mmec"`                  // MME Code
	RelativeMMECapacity uint8     `yaml:"relative_mme_capacity"` // S1AP RelativeMMECapacity
	TAIList             []TAIItem `yaml:"tai_list"`
}

// TAIRatNBIoT marks a TAIItem.RAT as NB-IoT-designated. Per 3GPP TS 23.401
// (RAT determination for CIoT), a Tracking Area never mixes WB-E-UTRAN and
// NB-IoT cells, so the MME determines a UE's NB-IoT/WB-E-UTRAN RAT from the
// TAI it attaches under. Any other value (including empty/unset) means
// ordinary terrestrial WB-E-UTRAN.
const TAIRatNBIoT = "nbiot"

type TAIItem struct {
	MCC string `yaml:"mcc"`
	MNC string `yaml:"mnc"`
	TAC uint16 `yaml:"tac"`
	// RAT designates this TA's access technology; see TAIRatNBIoT.
	RAT string `yaml:"rat"`
}

type S1APConfig struct {
	BindAddress string    `yaml:"bind_address"`
	BindPort    int       `yaml:"bind_port"`
	SCTPStreams int       `yaml:"sctp_streams"`
	QoS         QoSConfig `yaml:"qos"`
}

// QoSConfig controls a fixed outbound DSCP mark for one MME interface. DSCP
// is a pointer so an explicit CS0 (0) remains distinct from an omitted value.
type QoSConfig struct {
	DSCP *int `yaml:"dscp"`
}

// DiameterConfig contains shared Diameter transport and peer-routing settings.
// Peer capability is learned during CER/CEA; applications are deliberately not
// configured here.
type DiameterConfig struct {
	OriginHost    string               `yaml:"origin_host"`
	OriginRealm   string               `yaml:"origin_realm"`
	BindAddress   string               `yaml:"bind_addr"`
	BindTransport string               `yaml:"bind_transport"` // tcp (default) or sctp; applies only with bind_addr
	RetryDelay    time.Duration        `yaml:"retry_delay"`
	QoS           QoSConfig            `yaml:"qos"`
	Peers         []DiameterPeerConfig `yaml:"peers"`
}

// S13Config controls the 3GPP S13 Equipment Identity Register application.
// It deliberately lives under diameter because S13 uses the shared Diameter
// transport and application-aware routing table.
type S13Config struct {
	Enabled         bool          `yaml:"enabled"`
	CheckOnAttach   bool          `yaml:"check_on_attach"`
	CheckOnTAU      bool          `yaml:"check_on_tau"`
	FailurePolicy   string        `yaml:"failure_policy"`
	WhitelistPolicy string        `yaml:"whitelist_policy"`
	BlacklistPolicy string        `yaml:"blacklist_policy"`
	GreylistPolicy  string        `yaml:"greylist_policy"`
	Timeout         time.Duration `yaml:"timeout"`
}

// SGdConfig enables SMS in MME using the shared Diameter peer framework.  It
// intentionally has no peer or route settings: direct-peer capability routing
// and DRA routing are owned by DiameterConfig.
type SGdConfig struct {
	Enabled                bool   `yaml:"enabled"`
	SubscribeEPSOnlyAttach bool   `yaml:"subscribe_eps_only_attach"`
	SMSCAddress            string `yaml:"smsc_address"`
	// SGdSCAddressEncoding is "tbcd" (3GPP default) or "ascii_digits" for
	// interoperability with legacy Cisco deployments.
	SGdSCAddressEncoding string        `yaml:"sgd_sc_address_encoding"`
	MMENumberForMTSMS    string        `yaml:"mme_number_for_mt_sms"`
	TransactionTimeout   time.Duration `yaml:"transaction_timeout"`
	// NonBroadcastLAC is the location area code sent to a UE whose combined
	// Attach/TAU is accepted for "SMS only" with SMS in MME (TS 24.301
	// §5.5.1.3.4.2, TS 23.272 Annex C). No 2G/3G cell of the PLMN may
	// broadcast it. 0 or missing: DefaultNonBroadcastLAC.
	NonBroadcastLAC uint16 `yaml:"non_broadcast_lac"`
}

// DefaultNonBroadcastLAC is our own choice, not a 3GPP value: the highest code
// below the reserved FFFE (TS 23.003 §4.1).
const DefaultNonBroadcastLAC uint16 = 0xfffd

// SMSConfig is cross-cutting SMS routing policy that is not owned by either
// transport. PreferredTransport is only consulted for a UE registered on
// both SGd and SGs simultaneously; it has no effect when only one of
// sgd.enabled / sgs.enabled is true.
type SMSConfig struct {
	PreferredTransport string `yaml:"preferred_transport"` // "sgd" or "sgs"
}

// SGsConfig controls the MME-to-VLR SGs-AP association (TS 29.118), used for
// CS Fallback and/or SMS over SGs. Unlike SGd, SGs is not a Diameter
// application: the MME establishes its own outbound SCTP association to
// each configured VLR. TAILAIMap ties every TAI this MME serves to the LAI
// to present to the UE/VLR and to the specific VLR association to use, the
// same split open5gs uses (a "vlr" list plus a TAI-LAI "csmap"); there is no
// TMSI/NRI-based VLR pooling.
type SGsConfig struct {
	Enabled bool `yaml:"enabled"`
	// SMSOnly restricts the SGs association to SMS relay: the MME still
	// performs the SGs Location Update, but never treats the UE as CS
	// Fallback capable (no Extended Service Request/CSFB-indicator handling)
	// and tells it so: Additional update result "SMS only".
	SMSOnly           bool               `yaml:"smsonly"`
	ReconnectInterval time.Duration      `yaml:"reconnect_interval"`
	RequestTimeout    time.Duration      `yaml:"request_timeout"`
	QoS               QoSConfig          `yaml:"qos"`
	VLR               []SGsVLRConfig     `yaml:"vlr"`
	TAILAIMap         []SGsTAILAIMapItem `yaml:"tai_lai_map"`
}

type SGsVLRConfig struct {
	Name    string `yaml:"name"`
	Address string `yaml:"address"`
	Port    int    `yaml:"port"`
}

type SGsLAIItem struct {
	MCC string `yaml:"mcc"`
	MNC string `yaml:"mnc"`
	LAC uint16 `yaml:"lac"`
}

// SGsTAILAIMapItem pins one served TAI to the LAI the MME presents to the
// VLR/UE and to the specific VLR association (by name, from SGsConfig.VLR)
// used to reach it.
type SGsTAILAIMapItem struct {
	TAI TAIItem    `yaml:"tai"`
	LAI SGsLAIItem `yaml:"lai"`
	VLR string     `yaml:"vlr"`
}

// SLgConfig controls the MME-side TS 29.172 Diameter application.  Diameter
// transport and routing remain under diameter; SLg is disabled by default.
type SLgConfig struct {
	Enabled             bool          `yaml:"enabled"`
	TransactionTimeout  time.Duration `yaml:"transaction_timeout"`
	ReportTimeout       time.Duration `yaml:"report_timeout"`
	TransactionCapacity int           `yaml:"transaction_capacity"`
	// NotificationTimeout bounds how long handlePLR waits for the UE's
	// response to a TS 23.271 §9.1.15 step 4 LCS location-notification
	// before applying step 5's no-response rule. TS 24.080's own
	// lcs-LocationNotification operation comment states "Timer T(LCSN)=
	// 10s to 20s"; the upper bound is used as the default.
	NotificationTimeout time.Duration `yaml:"notification_timeout"`
}

// SLsConfig controls the optional outbound E-SMLC SCTP association. PPID 29
// is fixed by TS 29.171 and intentionally is not configurable.
type SLsConfig struct {
	Enabled           bool          `yaml:"enabled"`
	LocalAddress      string        `yaml:"local_address"`
	LocalPort         int           `yaml:"local_port"`
	RemoteAddress     string        `yaml:"remote_address"`
	RemotePort        int           `yaml:"remote_port"`
	ReconnectInterval time.Duration `yaml:"reconnect_interval"`
	RequestTimeout    time.Duration `yaml:"request_timeout"`
	MaxTransactions   int           `yaml:"max_transactions"`
	MaxPDUSize        int           `yaml:"max_pdu_size"`
}

// SBcAPConfig controls the CBC-initiated LTE public-warning SCTP interface.
// Warning persistence and expiry intentionally are not configuration of the
// MME: those remain CBC responsibilities.
type SBcAPConfig struct {
	Enabled              bool              `yaml:"enabled"`
	BindAddress          string            `yaml:"bind_address"`
	Port                 int               `yaml:"port"`
	TransactionTimeout   time.Duration     `yaml:"transaction_timeout"`
	AcceptLegacyPPIDZero bool              `yaml:"accept_legacy_ppid_zero"`
	QoS                  QoSConfig         `yaml:"qos"`
	Peers                []SBcAPPeerConfig `yaml:"peers"`
}

type SBcAPPeerConfig struct {
	Name      string   `yaml:"name"`
	Addresses []string `yaml:"addresses"`
}

type DiameterPeerConfig struct {
	Name      string `yaml:"name"`
	Address   string `yaml:"address"`
	Transport string `yaml:"transport"` // tcp (default) or sctp
	Priority  *int   `yaml:"priority"`  // lower wins; nil falls back to config order
}

// UnmarshalYAML keeps Diameter QoS deliberately process-wide. A peer-level
// setting would undermine the single common Diameter traffic class policy.
func (p *DiameterPeerConfig) UnmarshalYAML(value *yaml.Node) error {
	for i := 0; i+1 < len(value.Content); i += 2 {
		if value.Content[i].Value == "qos" {
			return fmt.Errorf("diameter peer qos is not supported; use diameter.qos")
		}
	}
	type raw DiameterPeerConfig
	var decoded raw
	if err := value.Decode(&decoded); err != nil {
		return err
	}
	*p = DiameterPeerConfig(decoded)
	return nil
}

type S6aConfig struct {
	SendPUROnDetach bool         `yaml:"send_pur_on_detach"`
	AIR             S6aAIRConfig `yaml:"air"`
	ULR             S6aULRConfig `yaml:"ulr"`
}

type S6aAIRConfig struct {
	RequestedVectors           uint32 `yaml:"requested_vectors"`
	ImmediateResponsePreferred bool   `yaml:"immediate_response_preferred"`
}

type S6aULRConfig struct {
	Flags uint32 `yaml:"flags"`
}

// DatabaseConfig configures the SQLite-backed recovery store. Each MME
// instance owns its own database file; there is no shared/networked mode
// (inter-MME context transfer is handled by S10, not a shared store).
type DatabaseConfig struct {
	Mode            string `yaml:"mode"` // memory | persistent
	Database        string `yaml:"database"` // SQLite file path
	MaxOpenConns    int    `yaml:"pool_size"`
	MaxIdleConns    int    `yaml:"pool_idle"`
	ConnMaxLifetime int    `yaml:"pool_recycle"` // seconds
}

type LoggingConfig struct {
	Level string `yaml:"level"`
	File  string `yaml:"file"`
}

type APIConfig struct {
	Enabled     bool     `yaml:"enabled"`
	BindAddress string   `yaml:"bind_address"`
	BindPort    int      `yaml:"bind_port"`
	TLSCertFile string   `yaml:"tls_cert_file"`
	TLSKeyFile  string   `yaml:"tls_key_file"`
	AuthEnabled bool     `yaml:"auth_enabled"`
	APIKeys     []string `yaml:"api_keys"`
}

type SecurityConfig struct {
	IntegrityAlgorithms []string `yaml:"integrity_algorithms"` // EIA2, EIA1, EIA0
	CipheringAlgorithms []string `yaml:"ciphering_algorithms"` // EEA2, EEA1, EEA0
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}

	cfg := &Config{
		NF: NFConfig{
			MMEGI:               1,
			MMEC:                1,
			RelativeMMECapacity: 255,
		},
		S1AP: S1APConfig{
			BindAddress: "0.0.0.0",
			BindPort:    36412,
			SCTPStreams: 2,
		},
		S6a: S6aConfig{
			SendPUROnDetach: true,
			AIR: S6aAIRConfig{
				RequestedVectors:           1,
				ImmediateResponsePreferred: true,
			},
			ULR: S6aULRConfig{
				Flags: 0x02,
			},
		},
		Diameter: DiameterConfig{RetryDelay: 5 * time.Second},
		S13: S13Config{
			FailurePolicy:   "allow",
			WhitelistPolicy: "allow",
			BlacklistPolicy: "reject",
			GreylistPolicy:  "allow",
			Timeout:         5 * time.Second,
		},
		SGd: SGdConfig{
			SubscribeEPSOnlyAttach: true,
			SGdSCAddressEncoding:   "tbcd",
			TransactionTimeout:     30 * time.Second,
		},
		SGs: SGsConfig{
			ReconnectInterval: 5 * time.Second,
			RequestTimeout:    10 * time.Second,
		},
		SMS: SMSConfig{
			PreferredTransport: "sgd",
		},
		SLg: SLgConfig{TransactionTimeout: 30 * time.Second, ReportTimeout: 30 * time.Second, TransactionCapacity: 1024, NotificationTimeout: 20 * time.Second},
		SLs: SLsConfig{LocalAddress: "0.0.0.0", RemotePort: 9082, ReconnectInterval: 5 * time.Second, RequestTimeout: 10 * time.Second, MaxTransactions: 1024, MaxPDUSize: 1 << 20},
		SBcAP: SBcAPConfig{
			BindAddress:        "0.0.0.0",
			Port:               29168,
			TransactionTimeout: 30 * time.Second,
		},
		S10: S10Config{
			BindAddress: "0.0.0.0",
			BindPort:    2124,
		},
		S11: S11Config{
			BindAddress: "0.0.0.0",
			BindPort:    2123,
			T3Response:  time.Second,
			N3Requests:  3,
		},
		Paging: PagingConfig{
			DDNEnabled:         true,
			RetryInterval:      2 * time.Second,
			MaxAttempts:        3,
			TransactionTimeout: 8 * time.Second,
		},
		GatewaySelection: GatewaySelectionConfig{
			DNS: GatewaySelectionDNSConfig{
				Resolver: GatewaySelectionResolverConfig{
					Timeout: 2 * time.Second,
					Retries: 2,
				},
				Cache: GatewaySelectionCacheConfig{
					Enabled:     true,
					MinTTL:      30 * time.Second,
					MaxTTL:      300 * time.Second,
					NegativeTTL: 10 * time.Second,
				},
			},
			PGW: GatewaySelectionPGWConfig{
				PreferS6AStatic: true,
			},
		},
		Database: DatabaseConfig{
			Mode:            "persistent",
			MaxOpenConns:    30,
			MaxIdleConns:    10,
			ConnMaxLifetime: 300,
		},
		Logging: LoggingConfig{Level: "info"},
		API: APIConfig{
			Enabled:     true,
			BindAddress: "0.0.0.0",
			BindPort:    8080,
		},
		Security: SecurityConfig{
			IntegrityAlgorithms: []string{"EIA2", "EIA1", "EIA0"},
			CipheringAlgorithms: []string{"EEA2", "EEA1", "EEA0"},
		},
		NAS: NASConfig{
			Timers: NASTimersConfig{
				T3402: nastimer.DefaultT3402,
				T3396: nastimer.DefaultT3396,
				T3412: nastimer.DefaultT3412,
				T3423: nastimer.DefaultT3423,
			},
		},
		EMMTimers: EMMTimersConfig{
			MobileReachableGuardSeconds:         240,
			ImplicitDetachSeconds:               300,
			ImplicitDetachCleanupTimeoutSeconds: 30,
		},
		Roaming: RoamingConfig{
			Policy: RoamingPolicyConfig{DefaultAction: RoamingActionDeny},
		},
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("config: parse: %w", err)
	}

	if cfg.NF.MCC == "" || cfg.NF.MNC == "" {
		return nil, fmt.Errorf("config: nf.mcc and nf.mnc are required")
	}
	if err := (plmn.PLMN{MCC: cfg.NF.MCC, MNC: cfg.NF.MNC}).Validate(); err != nil {
		return nil, fmt.Errorf("config: nf PLMN: %w", err)
	}
	if err := validateRoaming(cfg.Roaming); err != nil {
		return nil, err
	}
	if cfg.S11.T3Response <= 0 || cfg.S11.T3Response > time.Minute {
		return nil, fmt.Errorf("config: s11.t3_response must be between 1ms and 1m")
	}
	if cfg.S11.N3Requests < 0 || cfg.S11.N3Requests > 10 {
		return nil, fmt.Errorf("config: s11.n3_requests must be between 0 and 10")
	}
	for name, qos := range map[string]QoSConfig{
		"s1ap.qos":     cfg.S1AP.QoS,
		"sbcap.qos":    cfg.SBcAP.QoS,
		"diameter.qos": cfg.Diameter.QoS,
		"s10.qos":      cfg.S10.QoS,
		"s11.qos":      cfg.S11.QoS,
		"sgs.qos":      cfg.SGs.QoS,
	} {
		if err := validateQoS(qos); err != nil {
			return nil, fmt.Errorf("config: %s: %w", name, err)
		}
	}
	if cfg.Diameter.OriginHost == "" || cfg.Diameter.OriginRealm == "" {
		return nil, fmt.Errorf("config: diameter.origin_host and diameter.origin_realm are required")
	}
	if len(cfg.Diameter.Peers) == 0 {
		return nil, fmt.Errorf("config: diameter.peers must contain at least one peer")
	}
	if cfg.Diameter.BindAddress != "" {
		if cfg.Diameter.BindTransport == "" {
			cfg.Diameter.BindTransport = "tcp"
		}
		if cfg.Diameter.BindTransport != "tcp" && cfg.Diameter.BindTransport != "sctp" {
			return nil, fmt.Errorf("config: diameter.bind_transport must be tcp or sctp")
		}
	}
	for i := range cfg.Diameter.Peers {
		peer := &cfg.Diameter.Peers[i]
		if peer.Name == "" || peer.Address == "" {
			return nil, fmt.Errorf("config: diameter.peers[%d] name and address are required", i)
		}
		if peer.Transport == "" {
			peer.Transport = "tcp"
		}
		if peer.Transport != "tcp" && peer.Transport != "sctp" {
			return nil, fmt.Errorf("config: diameter.peers[%d].transport must be tcp or sctp", i)
		}
	}
	if cfg.S13.FailurePolicy != "allow" && cfg.S13.FailurePolicy != "reject" {
		return nil, fmt.Errorf("config: s13.failure_policy must be allow or reject")
	}
	for name, value := range map[string]string{
		"whitelist_policy": cfg.S13.WhitelistPolicy,
		"blacklist_policy": cfg.S13.BlacklistPolicy,
		"greylist_policy":  cfg.S13.GreylistPolicy,
	} {
		if value != "allow" && value != "reject" {
			return nil, fmt.Errorf("config: s13.%s must be allow or reject", name)
		}
	}
	if cfg.S13.Timeout <= 0 {
		return nil, fmt.Errorf("config: s13.timeout must be greater than 0")
	}
	if cfg.SGd.Enabled {
		if _, err := NormalizeE164(cfg.SGd.SMSCAddress); err != nil {
			return nil, fmt.Errorf("config: sgd.smsc_address: %w", err)
		}
		if _, err := NormalizeE164(cfg.SGd.MMENumberForMTSMS); err != nil {
			return nil, fmt.Errorf("config: sgd.mme_number_for_mt_sms: %w", err)
		}
		if cfg.SGd.SGdSCAddressEncoding == "" {
			cfg.SGd.SGdSCAddressEncoding = "tbcd"
		}
		if cfg.SGd.SGdSCAddressEncoding != "tbcd" && cfg.SGd.SGdSCAddressEncoding != "ascii_digits" {
			return nil, fmt.Errorf("config: sgd.sgd_sc_address_encoding must be tbcd or ascii_digits")
		}
		if cfg.SGd.NonBroadcastLAC == 0 {
			cfg.SGd.NonBroadcastLAC = DefaultNonBroadcastLAC
		}
		if cfg.SGd.NonBroadcastLAC == 0xfffe {
			return nil, fmt.Errorf("config: sgd.non_broadcast_lac must not be 65534 (reserved, TS 23.003)")
		}
		if cfg.SGd.TransactionTimeout <= 0 {
			return nil, fmt.Errorf("config: sgd.transaction_timeout must be greater than 0")
		}
	}
	if err := validateSGs(cfg.SGs); err != nil {
		return nil, err
	}
	if cfg.SMS.PreferredTransport == "" {
		cfg.SMS.PreferredTransport = "sgd"
	}
	if cfg.SMS.PreferredTransport != "sgd" && cfg.SMS.PreferredTransport != "sgs" {
		return nil, fmt.Errorf("config: sms.preferred_transport must be sgd or sgs")
	}
	if cfg.SLg.TransactionTimeout <= 0 || cfg.SLg.ReportTimeout <= 0 || cfg.SLg.TransactionCapacity < 1 || cfg.SLg.NotificationTimeout <= 0 {
		return nil, fmt.Errorf("config: slg transaction_timeout/report_timeout/notification_timeout must be greater than 0 and transaction_capacity must be at least 1")
	}
	if cfg.SLs.Enabled {
		if net.ParseIP(cfg.SLs.LocalAddress) == nil || net.ParseIP(cfg.SLs.RemoteAddress) == nil || cfg.SLs.RemotePort < 1 || cfg.SLs.RemotePort > 65535 || cfg.SLs.LocalPort < 0 || cfg.SLs.LocalPort > 65535 || cfg.SLs.ReconnectInterval <= 0 || cfg.SLs.RequestTimeout <= 0 || cfg.SLs.MaxTransactions < 1 || cfg.SLs.MaxPDUSize < 1024 {
			return nil, fmt.Errorf("config: sls requires valid addresses, ports, positive timeouts and bounded limits when enabled")
		}
	}
	if cfg.SBcAP.Enabled {
		if cfg.SBcAP.BindAddress == "" || cfg.SBcAP.Port < 1 || cfg.SBcAP.Port > 65535 {
			return nil, fmt.Errorf("config: sbcap.bind_address and sbcap.port must be valid when enabled")
		}
		if cfg.SBcAP.TransactionTimeout <= 0 {
			return nil, fmt.Errorf("config: sbcap.transaction_timeout must be greater than 0")
		}
		if len(cfg.SBcAP.Peers) == 0 {
			return nil, fmt.Errorf("config: sbcap.peers must contain at least one authorized CBC when enabled")
		}
		seenSBcAPNames := make(map[string]struct{}, len(cfg.SBcAP.Peers))
		for i, peer := range cfg.SBcAP.Peers {
			if peer.Name == "" || len(peer.Addresses) == 0 {
				return nil, fmt.Errorf("config: sbcap.peers[%d] name and addresses are required", i)
			}
			if _, exists := seenSBcAPNames[peer.Name]; exists {
				return nil, fmt.Errorf("config: duplicate sbcap peer name %q", peer.Name)
			}
			seenSBcAPNames[peer.Name] = struct{}{}
			for _, address := range peer.Addresses {
				if net.ParseIP(address) == nil {
					return nil, fmt.Errorf("config: sbcap.peers[%d] address %q must be an IP address", i, address)
				}
			}
		}
	}
	if cfg.S6a.AIR.RequestedVectors == 0 {
		return nil, fmt.Errorf("config: s6a.air.requested_vectors must be greater than 0")
	}
	if cfg.Operator.Name.Encoding == "" {
		cfg.Operator.Name.Encoding = "gsm7"
	}
	if cfg.NAS.Timers.T3412 <= 0 {
		return nil, fmt.Errorf("config: nas.timers.t3412 must be greater than 0")
	}
	if cfg.EMMTimers.MobileReachableGuardSeconds < 0 {
		return nil, fmt.Errorf("config: emm_timers.mobile_reachable_guard_seconds must not be negative")
	}
	if cfg.EMMTimers.ImplicitDetachSeconds <= 0 {
		return nil, fmt.Errorf("config: emm_timers.implicit_detach_seconds must be greater than 0")
	}
	if cfg.EMMTimers.ImplicitDetachCleanupTimeoutSeconds <= 0 {
		return nil, fmt.Errorf("config: emm_timers.implicit_detach_cleanup_timeout_seconds must be greater than 0")
	}
	// Keep duration conversion and the derived deadline safely within int64.
	if int64(cfg.NAS.Timers.T3412) > int64(^uint64(0)>>1)/int64(time.Second) ||
		int64(cfg.EMMTimers.MobileReachableGuardSeconds) > int64(^uint64(0)>>1)/int64(time.Second)-int64(cfg.NAS.Timers.T3412) {
		return nil, fmt.Errorf("config: emm_timers mobile-reachable duration overflows")
	}
	if _, err := nastimer.EncodeGPRSTimer(cfg.NAS.Timers.T3412); err != nil {
		return nil, fmt.Errorf("config: nas.timers.t3412: %w", err)
	}
	if cfg.NAS.Timers.T3402 > 0 {
		if _, err := nastimer.EncodeGPRSTimer(cfg.NAS.Timers.T3402); err != nil {
			return nil, fmt.Errorf("config: nas.timers.t3402: %w", err)
		}
	}
	if cfg.NAS.Timers.T3423 > 0 {
		if _, err := nastimer.EncodeGPRSTimer(cfg.NAS.Timers.T3423); err != nil {
			return nil, fmt.Errorf("config: nas.timers.t3423: %w", err)
		}
	}
	if cfg.NAS.Timers.T3396 > 0 {
		if _, err := nastimer.EncodeGPRSTimer3(cfg.NAS.Timers.T3396); err != nil {
			return nil, fmt.Errorf("config: nas.timers.t3396: %w", err)
		}
	}
	switch cfg.Operator.Name.Encoding {
	case "gsm7", "ucs2":
	default:
		return nil, fmt.Errorf("config: operator.name.encoding must be \"gsm7\" or \"ucs2\", got %q", cfg.Operator.Name.Encoding)
	}
	if cfg.Operator.NITZ.Enabled {
		if !cfg.Operator.NITZ.IncludeLocalTimeZone &&
			!cfg.Operator.NITZ.IncludeUniversalTimeAndLocalTimeZone &&
			!cfg.Operator.NITZ.IncludeDaylightSavingTime {
			cfg.Operator.NITZ.IncludeLocalTimeZone = true
			cfg.Operator.NITZ.IncludeUniversalTimeAndLocalTimeZone = true
			cfg.Operator.NITZ.IncludeDaylightSavingTime = true
		}
		if cfg.Operator.NITZ.Timezone != "" {
			if _, err := time.LoadLocation(cfg.Operator.NITZ.Timezone); err != nil {
				return nil, fmt.Errorf("config: operator.nitz.timezone %q: %w", cfg.Operator.NITZ.Timezone, err)
			}
		}
	}

	return cfg, nil
}

func validateQoS(cfg QoSConfig) error {
	if cfg.DSCP == nil {
		return nil
	}
	if *cfg.DSCP < 0 || *cfg.DSCP > 63 {
		return fmt.Errorf("dscp must be between 0 and 63, got %d", *cfg.DSCP)
	}
	return nil
}

func validateSGs(cfg SGsConfig) error {
	if !cfg.Enabled {
		return nil
	}
	if cfg.ReconnectInterval <= 0 || cfg.RequestTimeout <= 0 {
		return fmt.Errorf("config: sgs.reconnect_interval and sgs.request_timeout must be greater than 0")
	}
	if len(cfg.VLR) == 0 {
		return fmt.Errorf("config: sgs.vlr must contain at least one VLR when enabled")
	}
	vlrNames := make(map[string]struct{}, len(cfg.VLR))
	for i, vlr := range cfg.VLR {
		if vlr.Name == "" {
			return fmt.Errorf("config: sgs.vlr[%d].name is required", i)
		}
		if net.ParseIP(vlr.Address) == nil {
			return fmt.Errorf("config: sgs.vlr[%d].address must be an IP address", i)
		}
		if vlr.Port < 1 || vlr.Port > 65535 {
			return fmt.Errorf("config: sgs.vlr[%d].port must be between 1 and 65535", i)
		}
		if _, exists := vlrNames[vlr.Name]; exists {
			return fmt.Errorf("config: duplicate sgs.vlr name %q", vlr.Name)
		}
		vlrNames[vlr.Name] = struct{}{}
	}
	if len(cfg.TAILAIMap) == 0 {
		return fmt.Errorf("config: sgs.tai_lai_map must contain at least one entry when enabled")
	}
	seenTAI := make(map[plmn.PLMN]map[uint16]struct{}, len(cfg.TAILAIMap))
	for i, m := range cfg.TAILAIMap {
		taiPLMN := plmn.PLMN{MCC: m.TAI.MCC, MNC: m.TAI.MNC}
		if err := taiPLMN.Validate(); err != nil {
			return fmt.Errorf("config: sgs.tai_lai_map[%d].tai: %w", i, err)
		}
		laiPLMN := plmn.PLMN{MCC: m.LAI.MCC, MNC: m.LAI.MNC}
		if err := laiPLMN.Validate(); err != nil {
			return fmt.Errorf("config: sgs.tai_lai_map[%d].lai: %w", i, err)
		}
		if m.VLR == "" {
			return fmt.Errorf("config: sgs.tai_lai_map[%d].vlr is required", i)
		}
		if _, ok := vlrNames[m.VLR]; !ok {
			return fmt.Errorf("config: sgs.tai_lai_map[%d].vlr %q does not match any sgs.vlr[].name", i, m.VLR)
		}
		tacs, ok := seenTAI[taiPLMN]
		if !ok {
			tacs = make(map[uint16]struct{})
			seenTAI[taiPLMN] = tacs
		}
		if _, dup := tacs[m.TAI.TAC]; dup {
			return fmt.Errorf("config: sgs.tai_lai_map[%d] duplicates an already-mapped TAI", i)
		}
		tacs[m.TAI.TAC] = struct{}{}
	}
	return nil
}

func validateRoaming(cfg RoamingConfig) error {
	if cfg.Policy.DefaultAction != RoamingActionAllow && cfg.Policy.DefaultAction != RoamingActionDeny {
		return fmt.Errorf("config: roaming.policy.default_action must be allow or deny")
	}
	aclSeen := make(map[plmn.PLMN]struct{}, len(cfg.Policy.PLMNACL))
	for i, rule := range cfg.Policy.PLMNACL {
		if err := rule.PLMN.Validate(); err != nil {
			return fmt.Errorf("config: roaming.policy.plmn_acl[%d].plmn: %w", i, err)
		}
		if rule.Action != RoamingActionAllow && rule.Action != RoamingActionDeny {
			return fmt.Errorf("config: roaming.policy.plmn_acl[%d].action must be allow or deny", i)
		}
		if _, exists := aclSeen[rule.PLMN]; exists {
			return fmt.Errorf("config: duplicate roaming.policy.plmn_acl PLMN %s", rule.PLMN)
		}
		aclSeen[rule.PLMN] = struct{}{}
	}
	routeSeen := make(map[plmn.PLMN]struct{}, len(cfg.HSSRoutes))
	for i, route := range cfg.HSSRoutes {
		if err := route.PLMN.Validate(); err != nil {
			return fmt.Errorf("config: roaming.hss_routes[%d].plmn: %w", i, err)
		}
		if _, exists := routeSeen[route.PLMN]; exists {
			return fmt.Errorf("config: duplicate roaming.hss_routes PLMN %s", route.PLMN)
		}
		routeSeen[route.PLMN] = struct{}{}
	}
	return nil
}
