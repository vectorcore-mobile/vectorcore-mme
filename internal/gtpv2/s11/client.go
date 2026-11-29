// Package s11 implements the GTPv2-C S11 interface (MME ↔ S-GW).
// The MME is the originator: it sends CSR/MBR/DSR and receives the responses.
package s11

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/transportqos"
)

// ResultHandler receives decoded GTPv2-C responses asynchronously.
// Implementations must be safe to call from any goroutine.
type ResultHandler interface {
	HandleCSRResult(mmeUEID uint32, resp *gtpv2.CreateSessionResponse, err error)
	HandleMBRResult(mmeUEID uint32, correlationID string, resp *gtpv2.ModifyBearerResponse, err error)
	HandleDSRResult(mmeUEID uint32, linkedEBI uint8, err error)
	HandleRABRResult(mmeUEID uint32, result *gtpv2.ReleaseAccessBearersResult, err error)
	HandleDownlinkDataNotification(peer string, req *gtpv2.DownlinkDataNotification)
	HandleCreateBearerRequest(peer string, req *gtpv2.CreateBearerRequest)
	HandleUpdateBearerRequest(peer string, req *gtpv2.UpdateBearerRequest)
	HandleDeleteBearerRequest(peer string, req *gtpv2.DeleteBearerRequest)
}

// DeleteBearerFailureHandler is optionally implemented by the ResultHandler
// to learn that a Delete Bearer Command failed (TS 29.274 §7.2.17.2).
// mmeUEID and ebis come from the command; they are zero/nil when the
// indication matches no outstanding command.
type DeleteBearerFailureHandler interface {
	HandleDeleteBearerFailureIndication(peer string, mmeUEID uint32, ebis []uint8, fi *gtpv2.DeleteBearerFailureIndication)
}

// deleteBearerCommandTTL bounds how long an unanswered Delete Bearer Command
// is remembered. Its answer is a triggered Delete Bearer Request or a Delete
// Bearer Failure Indication.
var deleteBearerCommandTTL = 30 * time.Second

// PeerTEIDResolver is optionally implemented by the ResultHandler. It maps
// the MME's local S11 TEID to the S-GW's TEID for the header of a response
// the client sends on its own (TS 29.274 §5.5.1), returning 0 when unknown.
type PeerTEIDResolver interface {
	S11PeerTEID(localTEID uint32) uint32
}

// pending is stored in the correlation maps.
type pending struct {
	mmeUEID       uint32
	linkedEBI     uint8
	correlationID string
	peer          string
	requestTEID   uint32
	mmeS11TEID    uint32
	apn           string
	defaultEBI    uint8
	sessionState  string
	lastS11Proc   string
	transactionID string
	sentAt        time.Time
	ebis          []uint8
}

// Client is the S11 GTPv2-C UDP client. One per MME process.
type Client struct {
	cfg     config.S11Config
	log     *zap.Logger
	conn    *net.UDPConn
	handler ResultHandler

	seq        atomic.Uint32
	pendingCSR sync.Map // seqNum uint32 → pending
	pendingMBR sync.Map // seqNum uint32 → pending
	pendingDSR sync.Map // seqNum uint32 → pending
	pendingRAB sync.Map // seqNum uint32 → pending
	pendingDBC sync.Map // command seqNum uint32 → pending

	// contactedSGW records S-GW addresses sent a Create Session Request by
	// this run, so only the first one carries the Recovery IE.
	contactedSGW sync.Map // SGW address string → struct{}
}

// NewClient creates a Client. Call SetHandler before Start to wire up the result callbacks.
func NewClient(cfg config.S11Config, log *zap.Logger) (*Client, error) {
	return &Client{
		cfg: cfg,
		log: log,
	}, nil
}

// SetHandler wires the result callback. Must be called before Start.
func (c *Client) SetHandler(h ResultHandler) { c.handler = h }

// rejectHeaderTEID is the header TEID for a response the client builds itself
// (decode error, no handler). The request's own TEID is the MME's, so the
// S-GW's TEID is looked up; TS 29.274 §5.5.2 permits 0 when it is not known
// and the cause is not Context Not Found.
func (c *Client) rejectHeaderTEID(localTEID uint32) uint32 {
	if r, ok := c.handler.(PeerTEIDResolver); ok {
		return r.S11PeerTEID(localTEID)
	}
	return 0
}

// Start binds the UDP socket and starts the receive loop. Blocks until the
// socket is closed; call in a goroutine.
func (c *Client) Start() error {
	address := net.JoinHostPort(c.cfg.BindAddress, strconv.Itoa(c.cfg.BindPort))
	lc := net.ListenConfig{Control: transportqos.Control(c.cfg.QoS.DSCP)}
	packetConn, err := lc.ListenPacket(context.Background(), "udp", address)
	if err != nil {
		return fmt.Errorf("s11: bind UDP %s: %w", address, err)
	}
	conn, ok := packetConn.(*net.UDPConn)
	if !ok {
		_ = packetConn.Close()
		return fmt.Errorf("s11: bind UDP %s: unexpected socket type %T", address, packetConn)
	}
	c.conn = conn
	c.log.Info("s11: listening", zap.String("addr", conn.LocalAddr().String()))
	if tos, configured, _ := transportqos.TOS(c.cfg.QoS.DSCP); configured {
		c.log.Info("s11: outbound QoS configured", zap.Int("dscp", *c.cfg.QoS.DSCP), zap.String("tos", fmt.Sprintf("0x%02x", tos)))
	}
	c.recvLoop()
	return nil
}

// LocalIP returns the locally bound IP (for use as the MME S11 source IP in F-TEID IEs).
// Valid after Start has been called and the socket is bound.
func (c *Client) LocalIP() net.IP {
	if c.conn == nil {
		return net.ParseIP(c.cfg.BindAddress)
	}
	return c.conn.LocalAddr().(*net.UDPAddr).IP
}

// Close shuts down the S11 UDP socket. The receive loop exits when the socket closes.
// Call after Shutdown has sent all outstanding DSRs.
func (c *Client) Close() error {
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// SendCSR sends a Create Session Request and records the pending correlation.
func (c *Client) SendCSR(mmeUEID uint32, req *gtpv2.CreateSessionRequest) error {
	seq := c.nextSeq()
	firstContact := false
	if _, seen := c.contactedSGW.LoadOrStore(req.SGWAddress, struct{}{}); !seen {
		// First contact with this S-GW since start: the Recovery IE lets it
		// detect an MME restart (TS 29.274 §7.2.1, TS 23.007 §18).
		firstContact = true
		counter := c.cfg.RecoveryRestartCounter
		withRecovery := *req
		withRecovery.Recovery = &counter
		req = &withRecovery
	}
	buf := req.Encode(seq)
	if msg, err := gtpv2.Decode(buf); err == nil {
		c.log.Debug("s11: CSR encoded",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Uint32("seq", seq),
			zap.Int("csr_len", len(buf)),
			zap.Strings("csr_ie_list", ieListSummary(msg.IEs)),
			zap.Strings("csr_ie_details", gtpv2.DetailedIESummary(msg.IEs)))
	}
	c.pendingCSR.Store(seq, pending{mmeUEID: mmeUEID})
	if err := c.send(buf, req.SGWAddress); err != nil {
		c.pendingCSR.Delete(seq)
		if firstContact {
			c.contactedSGW.Delete(req.SGWAddress)
		}
		metrics.S11MessagesTotal.WithLabelValues("csr", "send_error").Inc()
		return err
	}
	c.retransmitUntilAnswered(&c.pendingCSR, seq, buf, req.SGWAddress, "csr", func(p pending) {
		c.handler.HandleCSRResult(p.mmeUEID, nil, gtpv2.ErrRequestTimeout)
	})
	c.log.Debug("s11: CSR sent", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("seq", seq))
	metrics.S11MessagesTotal.WithLabelValues("csr", "sent").Inc()
	return nil
}

// SendMBR sends a Modify Bearer Request.
func (c *Client) SendMBR(mmeUEID uint32, req *gtpv2.ModifyBearerRequest) error {
	seq := c.nextSeq()
	buf := req.Encode(seq)
	if msg, err := gtpv2.Decode(buf); err == nil {
		c.log.Debug("s11: MBR encoded",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Uint32("seq", seq),
			zap.Uint32("sgwc_teid", req.SGWC_TEID),
			zap.Uint8("ebi", req.EBI),
			zap.Uint32("enb_s1u_teid", req.ENBU_TEID),
			zap.String("enb_s1u_ipv4", req.ENBU_IP.String()),
			zap.Int("mbr_len", len(buf)),
			zap.Strings("mbr_ie_list", ieListSummary(msg.IEs)),
			zap.Strings("mbr_ie_details", gtpv2.DetailedIESummary(msg.IEs)))
	}
	c.pendingMBR.Store(seq, pending{mmeUEID: mmeUEID, correlationID: req.CorrelationID})
	if err := c.send(buf, req.SGWAddress); err != nil {
		c.pendingMBR.Delete(seq)
		metrics.S11MessagesTotal.WithLabelValues("mbr", "send_error").Inc()
		return err
	}
	// No result on timeout: the procedures waiting for a Modify Bearer
	// Response run their own timers.
	c.retransmitUntilAnswered(&c.pendingMBR, seq, buf, req.SGWAddress, "mbr", nil)
	c.log.Debug("s11: MBR sent", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("seq", seq))
	metrics.S11MessagesTotal.WithLabelValues("mbr", "sent").Inc()
	return nil
}

// SendDSR sends a Delete Session Request.
func (c *Client) SendDSR(mmeUEID uint32, req *gtpv2.DeleteSessionRequest) error {
	seq := c.nextSeq()
	buf := req.Encode(seq)
	c.pendingDSR.Store(seq, pending{mmeUEID: mmeUEID, linkedEBI: req.EBI})
	if err := c.send(buf, req.SGWAddress); err != nil {
		c.pendingDSR.Delete(seq)
		metrics.S11MessagesTotal.WithLabelValues("dsr", "send_error").Inc()
		return err
	}
	c.retransmitUntilAnswered(&c.pendingDSR, seq, buf, req.SGWAddress, "dsr", func(p pending) {
		c.handler.HandleDSRResult(p.mmeUEID, p.linkedEBI, gtpv2.ErrRequestTimeout)
	})
	c.log.Info("s11: DSR sent", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("seq", seq))
	metrics.S11MessagesTotal.WithLabelValues("dsr", "sent").Inc()
	return nil
}

// SendRABR sends a Release Access Bearers Request.
func (c *Client) SendRABR(mmeUEID uint32, req *gtpv2.ReleaseAccessBearersRequest) (uint32, error) {
	seq := c.nextSeq()
	buf := req.Encode(seq)
	sentAt := time.Now()
	c.pendingRAB.Store(seq, pending{
		mmeUEID:       mmeUEID,
		peer:          req.SGWAddress,
		requestTEID:   req.SGWC_TEID,
		mmeS11TEID:    req.MMES11TEID,
		apn:           req.APN,
		defaultEBI:    req.DefaultEBI,
		sessionState:  req.SessionState,
		lastS11Proc:   req.LastS11Procedure,
		transactionID: req.TransactionID,
		sentAt:        sentAt,
	})
	if err := c.send(buf, req.SGWAddress); err != nil {
		c.pendingRAB.Delete(seq)
		metrics.S11MessagesTotal.WithLabelValues("rabr", "send_error").Inc()
		return 0, err
	}
	// No result on timeout: the S1 release runs its own RABR timer.
	c.retransmitUntilAnswered(&c.pendingRAB, seq, buf, req.SGWAddress, "rabr", nil)
	c.log.Info("s11: RABR sent",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("event", "rabr_sent"),
		zap.String("peer", req.SGWAddress),
		zap.String("apn", req.APN),
		zap.Uint8("default_ebi", req.DefaultEBI),
		zap.Uint32("mme_s11_teid", req.MMES11TEID),
		zap.Uint32("sgw_s11_teid", req.SGWC_TEID),
		zap.Uint32("sequence", seq),
		zap.Uint8("originating_node", req.OriginatingNode),
		zap.String("session_state", req.SessionState),
		zap.String("last_s11_procedure", req.LastS11Procedure),
		zap.String("transaction_id", req.TransactionID))
	metrics.S11MessagesTotal.WithLabelValues("rabr", "sent").Inc()
	return seq, nil
}

// SendDeleteBearerCommand sends a Delete Bearer Command (TS 29.274
// §7.2.17.1) with a Command sequence number. The S-GW answers with a Delete
// Bearer Request carrying the same sequence number, delivered to
// HandleDeleteBearerRequest, or with a Delete Bearer Failure Indication.
func (c *Client) SendDeleteBearerCommand(cmd *gtpv2.DeleteBearerCommand) (uint32, error) {
	if len(cmd.Bearers) == 0 {
		return 0, fmt.Errorf("s11: Delete Bearer Command without bearers")
	}
	seq := gtpv2.CommandSeq(c.nextSeq())
	buf := cmd.Encode(seq)
	ebis := cmd.EBIs()
	c.pendingDBC.Store(seq, pending{mmeUEID: cmd.MMEUEID, peer: cmd.SGWAddress, requestTEID: cmd.SGWC_TEID, ebis: ebis, sentAt: time.Now()})
	if err := c.send(buf, cmd.SGWAddress); err != nil {
		c.pendingDBC.Delete(seq)
		metrics.S11MessagesTotal.WithLabelValues("delete_bearer_cmd", "send_error").Inc()
		return 0, err
	}
	// The command stays remembered for deleteBearerCommandTTL after the
	// last retransmission: its answer is a triggered request that may take
	// the whole P-GW/PCRF round trip.
	c.retransmitCommand(seq, buf, cmd.SGWAddress)
	time.AfterFunc(deleteBearerCommandTTL, func() {
		if v, ok := c.pendingDBC.LoadAndDelete(seq); ok {
			p := v.(pending)
			c.log.Warn("s11: Delete Bearer Command unanswered",
				zap.Uint32("mme_ue_id", p.mmeUEID),
				zap.Uint32("seq", seq),
				zap.Uint8s("ebis", p.ebis))
			metrics.S11MessagesTotal.WithLabelValues("delete_bearer_cmd", "timeout").Inc()
		}
	})
	c.log.Info("s11: Delete Bearer Command sent",
		zap.Uint32("mme_ue_id", cmd.MMEUEID),
		zap.String("peer", cmd.SGWAddress),
		zap.Uint32("sgw_s11_teid", cmd.SGWC_TEID),
		zap.Uint32("seq", seq),
		zap.Uint8s("ebis", ebis),
		zap.String("reason", cmd.Reason))
	metrics.S11MessagesTotal.WithLabelValues("delete_bearer_cmd", "sent").Inc()
	return seq, nil
}

func (c *Client) SendCreateBearerResponse(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.CreateBearerBearer, meta *gtpv2.CreateBearerResponseMeta) error {
	buf := gtpv2.EncodeCreateBearerResponseWithMeta(teid, seq, cause, bearers, meta)
	return c.sendResponse(buf, peer)
}

func (c *Client) SendDDNAck(peer string, teid uint32, seq uint32, cause uint8, delayValue *uint8) error {
	buf := gtpv2.EncodeDownlinkDataNotificationAck(teid, seq, cause, delayValue)
	return c.sendResponse(buf, peer)
}

// SendDDNFailureIndication sends a Downlink Data Notification Failure
// Indication (TS 29.274 §7.2.11.3). It is an initial message with no
// response; seq 0 allocates a fresh sequence number.
func (c *Client) SendDDNFailureIndication(peer string, teid uint32, seq uint32, cause uint8, imsi string) error {
	if seq == 0 {
		seq = c.nextSeq()
	}
	buf := gtpv2.EncodeDownlinkDataNotificationFailureIndication(teid, seq, cause, imsi)
	return c.sendResponse(buf, peer)
}

func (c *Client) SendCreateBearerResponseWithPiggybackMBR(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.CreateBearerBearer, meta *gtpv2.CreateBearerResponseMeta, mmeUEID uint32, mbr *gtpv2.ModifyBearerRequest) (uint32, error) {
	cbResp := gtpv2.EncodeCreateBearerResponseWithMeta(teid, seq, cause, bearers, meta)
	mbrSeq := c.nextSeq()
	mbrRaw := mbr.Encode(mbrSeq)
	piggy, err := gtpv2.EncodePiggybacked(cbResp, mbrRaw)
	if err != nil {
		return 0, err
	}
	c.pendingMBR.Store(mbrSeq, pending{mmeUEID: mmeUEID})
	if err := c.sendResponse(piggy, peer); err != nil {
		c.pendingMBR.Delete(mbrSeq)
		metrics.S11MessagesTotal.WithLabelValues("mbr", "send_error").Inc()
		return 0, err
	}
	c.log.Info("s11: Create Bearer Response with piggybacked MBR sent",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("create_bearer_seq", seq),
		zap.Uint32("mbr_seq", mbrSeq),
		zap.Int("mbr_len", len(mbrRaw)))
	metrics.S11MessagesTotal.WithLabelValues("mbr", "sent").Inc()
	return mbrSeq, nil
}

func (c *Client) SendUpdateBearerResponse(peer string, teid uint32, seq uint32, cause uint8, bearers []gtpv2.UpdateBearerBearer, meta *gtpv2.UpdateBearerResponseMeta) error {
	buf := gtpv2.EncodeUpdateBearerResponseWithMeta(teid, seq, cause, bearers, meta)
	return c.sendResponse(buf, peer)
}

func (c *Client) SendDeleteBearerResponse(peer string, teid uint32, seq uint32, cause uint8, ebis []uint8, meta *gtpv2.DeleteBearerResponseMeta) error {
	buf := gtpv2.EncodeDeleteBearerResponseWithMeta(teid, seq, cause, ebis, meta)
	return c.sendResponse(buf, peer)
}

func (c *Client) send(buf []byte, remote string) error {
	if remote == "" {
		return fmt.Errorf("s11: missing selected SGW address")
	}
	sgwAddr, err := net.ResolveUDPAddr("udp", remote)
	if err != nil {
		return fmt.Errorf("s11: resolve selected SGW address %q: %w", remote, err)
	}
	_, err = c.conn.WriteToUDP(buf, sgwAddr)
	return err
}

func (c *Client) sendResponse(buf []byte, remote string) error {
	sgwAddr, err := net.ResolveUDPAddr("udp", remote)
	if err != nil {
		return fmt.Errorf("s11: resolve response peer %q: %w", remote, err)
	}
	_, err = c.conn.WriteToUDP(buf, sgwAddr)
	return err
}

// t3 and n3 are the GTPv2 request retransmission timer and count (TS
// 29.274 §7.6).
func (c *Client) t3() time.Duration {
	if c.cfg.T3Response > 0 {
		return c.cfg.T3Response
	}
	return time.Second
}

func (c *Client) n3() int {
	if c.cfg.N3Requests > 0 {
		return c.cfg.N3Requests
	}
	return 0
}

// retransmitUntilAnswered resends an outstanding request, unchanged and with
// its sequence number, each time T3 expires without a response, up to N3
// times (TS 29.274 §7.6): over UDP one lost datagram would otherwise fail the
// procedure. When the last T3 expires the request is dropped from the
// pending map and, if given, onTimeout reports the failure. A response
// removes the request from the map, which stops the retransmissions. With N3
// set to 0 nothing is armed.
func (c *Client) retransmitUntilAnswered(m *sync.Map, seq uint32, buf []byte, remote, kind string, onTimeout func(pending)) {
	n3 := c.n3()
	if n3 == 0 {
		return
	}
	t3 := c.t3()
	attempt := 0
	var expire func()
	expire = func() {
		if _, ok := m.Load(seq); !ok {
			return // answered
		}
		if attempt >= n3 {
			v, ok := m.LoadAndDelete(seq)
			if !ok {
				return // answered just now
			}
			p := v.(pending)
			c.log.Warn("s11: no response after retransmissions",
				zap.String("message", kind),
				zap.Uint32("mme_ue_id", p.mmeUEID),
				zap.Uint32("seq", seq),
				zap.String("peer", remote),
				zap.Int("retransmissions", n3))
			metrics.S11MessagesTotal.WithLabelValues(kind, "timeout").Inc()
			if onTimeout != nil && c.handler != nil {
				onTimeout(p)
			}
			return
		}
		attempt++
		if err := c.send(buf, remote); err != nil {
			c.log.Warn("s11: retransmission send failed",
				zap.String("message", kind), zap.Uint32("seq", seq), zap.Error(err))
		} else {
			c.log.Info("s11: request retransmitted (T3 expired)",
				zap.String("message", kind),
				zap.Uint32("seq", seq),
				zap.String("peer", remote),
				zap.Int("retransmission", attempt))
			metrics.S11MessagesTotal.WithLabelValues(kind, "retransmitted").Inc()
		}
		time.AfterFunc(t3, expire)
	}
	time.AfterFunc(t3, expire)
}

// retransmitCommand is retransmitUntilAnswered for a Delete Bearer Command:
// after the last retransmission the command is left for its TTL instead of
// being dropped.
func (c *Client) retransmitCommand(seq uint32, buf []byte, remote string) {
	n3 := c.n3()
	if n3 == 0 {
		return
	}
	t3 := c.t3()
	attempt := 0
	var expire func()
	expire = func() {
		if _, ok := c.pendingDBC.Load(seq); !ok || attempt >= n3 {
			return
		}
		attempt++
		if err := c.send(buf, remote); err != nil {
			c.log.Warn("s11: retransmission send failed",
				zap.String("message", "delete_bearer_cmd"), zap.Uint32("seq", seq), zap.Error(err))
		} else {
			c.log.Info("s11: request retransmitted (T3 expired)",
				zap.String("message", "delete_bearer_cmd"),
				zap.Uint32("seq", seq),
				zap.String("peer", remote),
				zap.Int("retransmission", attempt))
			metrics.S11MessagesTotal.WithLabelValues("delete_bearer_cmd", "retransmitted").Inc()
		}
		time.AfterFunc(t3, expire)
	}
	time.AfterFunc(t3, expire)
}

func (c *Client) nextSeq() uint32 {
	return c.seq.Add(1)
}

func (c *Client) buildEchoResponse(seq uint32) []byte {
	return gtpv2.EncodeNoTEID(&gtpv2.Message{
		Type:   gtpv2.MsgEchoResponse,
		SeqNum: seq,
		IEs:    []gtpv2.IE{gtpv2.EncodeRecovery(c.cfg.RecoveryRestartCounter)},
	})
}

func (c *Client) recvLoop() {
	buf := make([]byte, 65535)
	for {
		n, remote, err := c.conn.ReadFromUDP(buf)
		if err != nil {
			c.log.Warn("s11: recv error", zap.Error(err))
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go c.dispatch(pkt, remote)
	}
}

func (c *Client) dispatch(pkt []byte, remote *net.UDPAddr) {
	msgs, err := gtpv2.DecodeAll(pkt)
	if err != nil {
		c.log.Warn("s11: decode error", zap.String("raw_hex", hex.EncodeToString(pkt)), zap.Error(err))
		return
	}
	for _, msg := range msgs {
		c.dispatchMessage(msg, pkt, remote)
	}
}

func (c *Client) dispatchMessage(msg *gtpv2.Message, pkt []byte, remote *net.UDPAddr) {
	switch msg.Type {
	case gtpv2.MsgEchoRequest:
		resp := c.buildEchoResponse(msg.SeqNum)
		if _, err := c.conn.WriteToUDP(resp, remote); err != nil {
			c.log.Warn("s11: Echo Response send error", zap.String("remote", remote.String()), zap.Error(err))
			return
		}
		c.log.Debug("s11: Echo Request handled", zap.String("remote", remote.String()), zap.Uint32("seq", msg.SeqNum))

	case gtpv2.MsgCreateSessionResponse:
		v, ok := c.pendingCSR.LoadAndDelete(msg.SeqNum)
		if !ok {
			c.log.Warn("s11: CSRsp for unknown seq", zap.Uint32("seq", msg.SeqNum))
			return
		}
		p := v.(pending)
		resp, decErr := gtpv2.DecodeCreateSessionResponse(msg)
		if decErr != nil {
			metrics.S11MessagesTotal.WithLabelValues("csr", "decode_error").Inc()
			c.handler.HandleCSRResult(p.mmeUEID, nil, decErr)
			return
		}
		causeDetails, _ := gtpv2.DecodeCauseDetails(gtpv2.FindIE(msg.IEs, gtpv2.IETypeCause, 0))
		if causeDetails == nil {
			causeDetails = &gtpv2.CauseDetails{}
		}
		c.log.Debug("s11: CSRsp received", zap.Uint32("mme_ue_id", p.mmeUEID),
			zap.Uint8("cause", resp.Cause),
			zap.String("cause_name", gtpv2.CauseName(resp.Cause)),
			zap.Int("raw_csrsp_len", len(pkt)),
			zap.Strings("csrsp_ie_list", ieListSummary(msg.IEs)),
			zap.Strings("csrsp_ie_details", gtpv2.DetailedIESummary(msg.IEs)),
			zap.Uint8("cause_flags", causeDetails.Flags),
			zap.Uint8("offending_ie_type", causeDetails.OffendingIEType),
			zap.Uint8("offending_ie_instance", causeDetails.OffendingIEInstance))
		if resp.Cause == gtpv2.CauseRequestAccepted {
			metrics.S11MessagesTotal.WithLabelValues("csr", "accepted").Inc()
		} else {
			metrics.S11MessagesTotal.WithLabelValues("csr", "rejected").Inc()
		}
		c.handler.HandleCSRResult(p.mmeUEID, resp, nil)

	case gtpv2.MsgModifyBearerResponse:
		v, ok := c.pendingMBR.LoadAndDelete(msg.SeqNum)
		if !ok {
			c.log.Warn("s11: MBRsp for unknown seq", zap.Uint32("seq", msg.SeqNum))
			return
		}
		p := v.(pending)
		resp, decErr := gtpv2.DecodeModifyBearerResponse(msg)
		if decErr != nil {
			metrics.S11MessagesTotal.WithLabelValues("mbr", "decode_error").Inc()
			c.handler.HandleMBRResult(p.mmeUEID, p.correlationID, nil, decErr)
			return
		}
		c.log.Debug("s11: MBRsp received", zap.Uint32("mme_ue_id", p.mmeUEID),
			zap.Uint8("cause", resp.Cause),
			zap.String("cause_name", gtpv2.CauseName(resp.Cause)),
			zap.Int("modified_bearers", len(resp.ModifiedBearers)),
			zap.Int("removed_bearers", len(resp.RemovedBearers)))
		if resp.Cause == gtpv2.CauseRequestAccepted || resp.Cause == gtpv2.CauseRequestAcceptedPartially {
			metrics.S11MessagesTotal.WithLabelValues("mbr", "accepted").Inc()
			c.handler.HandleMBRResult(p.mmeUEID, p.correlationID, resp, nil)
		} else {
			metrics.S11MessagesTotal.WithLabelValues("mbr", "rejected").Inc()
			c.handler.HandleMBRResult(p.mmeUEID, p.correlationID, resp,
				fmt.Errorf("s11: MBRsp cause %d", resp.Cause))
		}

	case gtpv2.MsgCreateBearerRequest:
		req, decErr := gtpv2.DecodeCreateBearerRequest(msg)
		if decErr != nil {
			c.log.Warn("s11: Create Bearer Request decode error",
				zap.String("remote", remote.String()),
				zap.Uint32("seq", msg.SeqNum),
				zap.Uint32("teid", msg.TEID),
				zap.String("raw_hex", hex.EncodeToString(pkt)),
				zap.Error(decErr))
			cause := gtpv2.DecodeErrorCause(decErr)
			resp := gtpv2.EncodeCreateBearerResponse(c.rejectHeaderTEID(msg.TEID), msg.SeqNum, cause, nil)
			_, _ = c.conn.WriteToUDP(resp, remote)
			return
		}
		fields := []zap.Field{
			zap.String("remote", remote.String()),
			zap.Uint32("seq", req.SeqNum),
			zap.Uint32("teid", req.TEID),
			zap.Uint8("linked_ebi", req.LinkedEBI),
			zap.Int("bearer_count", len(req.Bearers)),
		}
		for i, b := range req.Bearers {
			fields = append(fields,
				zap.Uint8(fmt.Sprintf("bearer_%d_ebi", i), b.EBI),
				zap.Uint8(fmt.Sprintf("bearer_%d_qci", i), b.QCI),
				zap.Uint32(fmt.Sprintf("bearer_%d_sgw_s1u_teid", i), b.SGWS1UTEID),
				zap.String(fmt.Sprintf("bearer_%d_tft_hex", i), hex.EncodeToString(b.TFT)))
		}
		c.log.Debug("s11: Create Bearer Request received", fields...)
		if c.handler == nil {
			resp := gtpv2.EncodeCreateBearerResponse(c.rejectHeaderTEID(req.TEID), req.SeqNum, gtpv2.CauseServiceNotSupported, req.Bearers)
			_, _ = c.conn.WriteToUDP(resp, remote)
			metrics.S11MessagesTotal.WithLabelValues("create_bearer", "rejected").Inc()
			return
		}
		c.handler.HandleCreateBearerRequest(remote.String(), req)

	case gtpv2.MsgDownlinkDataNotification:
		req, decErr := gtpv2.DecodeDownlinkDataNotification(msg)
		if decErr != nil {
			c.log.Warn("s11: Downlink Data Notification decode error",
				zap.String("remote", remote.String()),
				zap.Uint32("seq", msg.SeqNum),
				zap.Uint32("teid", msg.TEID),
				zap.String("raw_hex", hex.EncodeToString(pkt)),
				zap.Error(decErr))
			if c.handler != nil {
				c.handler.HandleDownlinkDataNotification(remote.String(), &gtpv2.DownlinkDataNotification{
					TEID:   msg.TEID,
					SeqNum: msg.SeqNum,
				})
			}
			return
		}
		fields := []zap.Field{
			zap.String("remote", remote.String()),
			zap.Uint32("seq", req.SeqNum),
			zap.Uint32("teid", req.TEID),
		}
		if req.EBI != nil {
			fields = append(fields, zap.Uint8("ebi", *req.EBI))
		}
		if req.ARP != nil {
			fields = append(fields, zap.Uint8("arp", *req.ARP))
		}
		if req.IMSI != "" {
			fields = append(fields, zap.String("imsi", req.IMSI))
		}
		if req.SenderFTEID != nil {
			fields = append(fields,
				zap.Uint32("sender_fteid_teid", req.SenderFTEID.TEID),
				zap.String("sender_fteid_ip", req.SenderFTEID.IP.String()))
		}
		if req.DelayValue != nil {
			fields = append(fields, zap.Uint8("delay_value", *req.DelayValue))
		}
		fields = append(fields,
			zap.Bool("paging_service_info_present", len(req.PagingServiceInfo) > 0),
			zap.Int("unknown_ie_count", len(req.LowPriorityRawIEs)+len(req.AdditionalEBIRawIE)))
		c.log.Info("s11: Downlink Data Notification received", fields...)
		metrics.S11MessagesTotal.WithLabelValues("ddn", "received").Inc()
		if c.handler != nil {
			c.handler.HandleDownlinkDataNotification(remote.String(), req)
		}

	case gtpv2.MsgUpdateBearerRequest:
		req, decErr := gtpv2.DecodeUpdateBearerRequest(msg)
		if decErr != nil {
			c.log.Warn("s11: Update Bearer Request decode error",
				zap.String("remote", remote.String()),
				zap.Uint32("seq", msg.SeqNum),
				zap.Uint32("teid", msg.TEID),
				zap.String("raw_hex", hex.EncodeToString(pkt)),
				zap.Error(decErr))
			resp := gtpv2.EncodeUpdateBearerResponse(c.rejectHeaderTEID(msg.TEID), msg.SeqNum, gtpv2.DecodeErrorCause(decErr), nil)
			_, _ = c.conn.WriteToUDP(resp, remote)
			return
		}
		fields := []zap.Field{
			zap.String("remote", remote.String()),
			zap.Uint32("seq", req.SeqNum),
			zap.Uint32("teid", req.TEID),
			zap.Int("bearer_count", len(req.Bearers)),
		}
		for i, b := range req.Bearers {
			fields = append(fields,
				zap.Uint8(fmt.Sprintf("bearer_%d_ebi", i), b.EBI),
				zap.Uint8(fmt.Sprintf("bearer_%d_qci", i), b.QCI),
				zap.String(fmt.Sprintf("bearer_%d_tft_hex", i), hex.EncodeToString(b.TFT)))
		}
		c.log.Debug("s11: Update Bearer Request received", fields...)
		if c.handler == nil {
			resp := gtpv2.EncodeUpdateBearerResponse(c.rejectHeaderTEID(req.TEID), req.SeqNum, gtpv2.CauseServiceNotSupported, req.Bearers)
			_, _ = c.conn.WriteToUDP(resp, remote)
			metrics.S11MessagesTotal.WithLabelValues("update_bearer", "rejected").Inc()
			return
		}
		c.handler.HandleUpdateBearerRequest(remote.String(), req)

	case gtpv2.MsgDeleteBearerRequest:
		req, decErr := gtpv2.DecodeDeleteBearerRequest(msg)
		if decErr != nil {
			c.log.Warn("s11: Delete Bearer Request decode error",
				zap.String("remote", remote.String()),
				zap.Uint32("seq", msg.SeqNum),
				zap.Uint32("teid", msg.TEID),
				zap.String("raw_hex", hex.EncodeToString(pkt)),
				zap.Error(decErr))
			resp := gtpv2.EncodeDeleteBearerResponse(c.rejectHeaderTEID(msg.TEID), msg.SeqNum, gtpv2.DecodeErrorCause(decErr), nil)
			_, _ = c.conn.WriteToUDP(resp, remote)
			return
		}
		c.log.Debug("s11: Delete Bearer Request received",
			zap.String("remote", remote.String()),
			zap.Uint32("seq", req.SeqNum),
			zap.Uint32("teid", req.TEID),
			zap.Uint8s("ebis", req.EBIs))
		if req.SeqNum&gtpv2.CommandSeqFlag != 0 {
			if v, ok := c.pendingDBC.LoadAndDelete(req.SeqNum); ok {
				p := v.(pending)
				c.log.Info("s11: Delete Bearer Request triggered by Delete Bearer Command",
					zap.Uint32("mme_ue_id", p.mmeUEID),
					zap.Uint32("seq", req.SeqNum),
					zap.Uint8s("command_ebis", p.ebis),
					zap.Uint8s("ebis", req.EBIs))
				metrics.S11MessagesTotal.WithLabelValues("delete_bearer_cmd", "accepted").Inc()
			}
		}
		if c.handler == nil {
			resp := gtpv2.EncodeDeleteBearerResponse(c.rejectHeaderTEID(req.TEID), req.SeqNum, gtpv2.CauseServiceNotSupported, req.EBIs)
			_, _ = c.conn.WriteToUDP(resp, remote)
			metrics.S11MessagesTotal.WithLabelValues("delete_bearer", "rejected").Inc()
			return
		}
		c.handler.HandleDeleteBearerRequest(remote.String(), req)

	case gtpv2.MsgDeleteBearerFailureIndication:
		c.handleDeleteBearerFailureIndication(msg, pkt, remote)

	case gtpv2.MsgDeleteSessionResponse:
		v, ok := c.pendingDSR.LoadAndDelete(msg.SeqNum)
		if !ok {
			c.log.Warn("s11: DSRsp for unknown seq", zap.Uint32("seq", msg.SeqNum))
			return
		}
		p := v.(pending)
		cause, decErr := gtpv2.DecodeDeleteSessionResponse(msg)
		if decErr != nil {
			metrics.S11MessagesTotal.WithLabelValues("dsr", "decode_error").Inc()
			c.handler.HandleDSRResult(p.mmeUEID, p.linkedEBI, decErr)
			return
		}
		c.log.Debug("s11: DSRsp received", zap.Uint32("mme_ue_id", p.mmeUEID),
			zap.Uint8("linked_ebi", p.linkedEBI),
			zap.Uint8("cause", cause), zap.String("cause_name", gtpv2.CauseName(cause)))
		metrics.S11MessagesTotal.WithLabelValues("dsr", "received").Inc()
		if cause != gtpv2.CauseRequestAccepted {
			c.handler.HandleDSRResult(p.mmeUEID, p.linkedEBI, fmt.Errorf("s11: DSRsp cause %d", cause))
			return
		}
		c.handler.HandleDSRResult(p.mmeUEID, p.linkedEBI, nil)

	case gtpv2.MsgReleaseAccessBearersResponse:
		v, ok := c.pendingRAB.LoadAndDelete(msg.SeqNum)
		if !ok {
			c.log.Warn("s11: RABRsp for unknown seq", zap.Uint32("seq", msg.SeqNum))
			return
		}
		p := v.(pending)
		resp, decErr := gtpv2.DecodeReleaseAccessBearersResponse(msg)
		if decErr != nil {
			metrics.S11MessagesTotal.WithLabelValues("rabr", "decode_error").Inc()
			c.handler.HandleRABRResult(p.mmeUEID, nil, decErr)
			return
		}
		result := &gtpv2.ReleaseAccessBearersResult{
			Peer:                       remote.String(),
			SeqNum:                     msg.SeqNum,
			RequestedSGWCTEID:          p.requestTEID,
			RequestedMMES11TEID:        p.mmeS11TEID,
			ResponseHeaderTEID:         msg.TEID,
			APN:                        p.apn,
			DefaultEBI:                 p.defaultEBI,
			SessionState:               p.sessionState,
			LastSuccessfulS11Procedure: p.lastS11Proc,
			TransactionID:              p.transactionID,
			SentAt:                     p.sentAt,
			Elapsed:                    time.Since(p.sentAt),
			Cause:                      resp.Cause,
		}
		c.log.Info("s11: RABRsp received",
			zap.Uint32("mme_ue_id", p.mmeUEID),
			zap.String("event", "rabr_response"),
			zap.String("peer", remote.String()),
			zap.String("apn", p.apn),
			zap.Uint8("default_ebi", p.defaultEBI),
			zap.Uint32("sequence", msg.SeqNum),
			zap.Uint32("requested_sgw_s11_teid", p.requestTEID),
			zap.Uint32("response_header_teid", msg.TEID),
			zap.Uint8("cause", resp.Cause),
			zap.String("cause_name", gtpv2.CauseName(resp.Cause)),
			zap.Int64("elapsed_ms", result.Elapsed.Milliseconds()))
		if resp.Cause == gtpv2.CauseRequestAccepted {
			metrics.S11MessagesTotal.WithLabelValues("rabr", "accepted").Inc()
			c.handler.HandleRABRResult(p.mmeUEID, result, nil)
			return
		}
		metrics.S11MessagesTotal.WithLabelValues("rabr", "rejected").Inc()
		c.handler.HandleRABRResult(p.mmeUEID, result, fmt.Errorf("s11: RABRsp cause %d", resp.Cause))

	default:
		c.log.Debug("s11: unexpected message type", zap.Uint8("type", msg.Type))
	}
}

func (c *Client) handleDeleteBearerFailureIndication(msg *gtpv2.Message, pkt []byte, remote *net.UDPAddr) {
	fi, decErr := gtpv2.DecodeDeleteBearerFailureIndication(msg)
	if decErr != nil {
		c.log.Warn("s11: Delete Bearer Failure Indication decode error",
			zap.String("remote", remote.String()),
			zap.Uint32("seq", msg.SeqNum),
			zap.String("raw_hex", hex.EncodeToString(pkt)),
			zap.Error(decErr))
		metrics.S11MessagesTotal.WithLabelValues("delete_bearer_cmd", "decode_error").Inc()
		return
	}
	v, ok := c.pendingDBC.LoadAndDelete(fi.SeqNum)
	var p pending
	if ok {
		p = v.(pending)
	} else {
		c.log.Warn("s11: Delete Bearer Failure Indication for unknown seq",
			zap.String("remote", remote.String()),
			zap.Uint32("seq", fi.SeqNum),
			zap.Uint8("cause", fi.Cause))
	}
	metrics.S11MessagesTotal.WithLabelValues("delete_bearer_cmd", "failed").Inc()
	if h, ok := c.handler.(DeleteBearerFailureHandler); ok {
		h.HandleDeleteBearerFailureIndication(remote.String(), p.mmeUEID, p.ebis, fi)
	}
}

func ieListSummary(ies []gtpv2.IE) []string {
	out := make([]string, 0, len(ies))
	for _, ie := range ies {
		out = append(out, fmt.Sprintf("type=%d instance=%d len=%d", ie.Type, ie.Instance, len(ie.Value)))
	}
	return out
}
