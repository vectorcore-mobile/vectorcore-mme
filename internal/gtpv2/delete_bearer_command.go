package gtpv2

import "fmt"

// CommandSeqFlag is the most significant bit of the 24-bit GTPv2 sequence
// number. It is set on a Command message and on the Request it triggers so
// the two never clash with ordinary request sequence numbers (TS 29.274 §7.6).
const CommandSeqFlag uint32 = 0x800000

// CommandSeq turns an allocated sequence number into a Command sequence
// number: 23 low bits from n, most significant bit set.
func CommandSeq(n uint32) uint32 {
	return n&(CommandSeqFlag-1) | CommandSeqFlag
}

// DeleteBearerCommand asks the S-GW/P-GW to deactivate dedicated bearers of
// one PDN connection (TS 29.274 §7.2.17.1, MME-Initiated Dedicated Bearer
// Deactivation, TS 23.401 §5.4.4.2). SGWC_TEID is the S-GW S11 TEID of that
// PDN connection's session.
type DeleteBearerCommand struct {
	SGWAddress string
	SGWC_TEID  uint32
	Bearers    []DeleteBearerCommandBearer

	IncludeULI          bool
	ULIPLMN             [3]byte
	ULITAC              uint16
	ULIECI              uint32
	IncludeULITimestamp bool
	ULITimestamp        uint32

	// MMEUEID and Reason are local bookkeeping and are not encoded.
	MMEUEID uint32
	Reason  string
}

// DeleteBearerCommandBearer is one Bearer Context of a Delete Bearer Command.
type DeleteBearerCommandBearer struct {
	EBI         uint8
	RANNASCause *RANNASCause
}

// EBIs returns the bearer identities in the command, in order.
func (c *DeleteBearerCommand) EBIs() []uint8 {
	out := make([]uint8, 0, len(c.Bearers))
	for _, b := range c.Bearers {
		out = append(out, b.EBI)
	}
	return out
}

// Encode builds the Delete Bearer Command with the given sequence number,
// which the caller must already have marked with CommandSeqFlag.
func (c *DeleteBearerCommand) Encode(seq uint32) []byte {
	ies := make([]IE, 0, len(c.Bearers)+2)
	for _, b := range c.Bearers {
		children := []IE{EncodeEBI(b.EBI, 0)}
		if b.RANNASCause != nil {
			children = append(children, EncodeRANNASCause(*b.RANNASCause))
		}
		ies = append(ies, EncodeGrouped(IETypeBearerContext, 0, children))
	}
	if c.IncludeULI {
		ies = append(ies, EncodeULI(c.ULIPLMN, c.ULITAC, c.ULIECI))
		if c.IncludeULITimestamp {
			ies = append(ies, EncodeULITimestamp(c.ULITimestamp))
		}
	}
	return Encode(&Message{
		Type:   MsgDeleteBearerCommand,
		TEID:   c.SGWC_TEID,
		SeqNum: seq,
		IEs:    ies,
	})
}

// DeleteBearerFailureIndication reports that none of the bearers in a Delete
// Bearer Command could be deleted (TS 29.274 §7.2.17.2).
type DeleteBearerFailureIndication struct {
	TEID    uint32
	SeqNum  uint32
	Cause   uint8
	Bearers []DeleteBearerFailedBearer
}

// DeleteBearerFailedBearer is one failed bearer and its cause, when given.
type DeleteBearerFailedBearer struct {
	EBI   uint8
	Cause uint8
}

// DecodeDeleteBearerFailureIndication decodes a Delete Bearer Failure Indication.
func DecodeDeleteBearerFailureIndication(m *Message) (*DeleteBearerFailureIndication, error) {
	if m.Type != MsgDeleteBearerFailureIndication {
		return nil, fmt.Errorf("gtpv2: expected Delete Bearer Failure Indication (67), got %d", m.Type)
	}
	cause, err := DecodeCause(FindIE(m.IEs, IETypeCause, 0))
	if err != nil {
		return nil, fmt.Errorf("%w: Delete Bearer Failure Indication missing Cause", ErrMandatoryIEMissing)
	}
	fi := &DeleteBearerFailureIndication{TEID: m.TEID, SeqNum: m.SeqNum, Cause: cause}
	for _, ie := range m.IEs {
		if ie.Type != IETypeBearerContext || ie.Instance != 0 {
			continue
		}
		children, err := FindGroupedIEs(&ie)
		if err != nil {
			return nil, err
		}
		ebiIE := FindIE(children, IETypeEBI, 0)
		if ebiIE == nil {
			return nil, fmt.Errorf("%w: Delete Bearer Failure Indication Bearer Context missing EPS Bearer ID", ErrMandatoryIEMissing)
		}
		ebi, err := DecodeEBI(ebiIE)
		if err != nil {
			return nil, fmt.Errorf("%w: Delete Bearer Failure Indication invalid EPS Bearer ID: %v", ErrMandatoryIEIncorrect, err)
		}
		b := DeleteBearerFailedBearer{EBI: ebi, Cause: cause}
		if c, err := DecodeCause(FindIE(children, IETypeCause, 0)); err == nil {
			b.Cause = c
		}
		fi.Bearers = append(fi.Bearers, b)
	}
	return fi, nil
}
