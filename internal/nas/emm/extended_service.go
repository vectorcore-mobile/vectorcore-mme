package emm

import (
	"encoding/binary"
	"fmt"
)

const (
	// ServiceTypeMobileOriginatingCSFallback is the Extended Service Request
	// service type for an MO CS fallback request.
	ServiceTypeMobileOriginatingCSFallback uint8 = 0
	// ServiceTypeMobileTerminatingCSFallback is the Extended Service Request
	// service type a UE sends in response to being paged for CS Fallback
	// (TS 24.301 §9.9.3.27 table 9.9.3.27.1, value 1).
	ServiceTypeMobileTerminatingCSFallback uint8 = 1
)

// ExtendedServiceRequest holds the decoded fields of a plain NAS Extended
// Service Request message body (after the 2-byte NAS header).
type ExtendedServiceRequest struct {
	NASKeySetIdentifier uint8
	ServiceType         uint8
	MobileIdentity      []byte
	IdentityType        uint8
	MTMSI               uint32
	GUTI                *GUTI
	// EPSBearerStatus is the optional EPS bearer context status (IEI 0x57,
	// TS 24.301 §8.2.15.4); nil when absent or malformed.
	EPSBearerStatus *EPSBearerContextStatus
}

// DecodeExtendedServiceRequest decodes the subset of Extended Service Request
// fields needed for idle UE rebind from Initial UE Message.
func DecodeExtendedServiceRequest(data []byte) (*ExtendedServiceRequest, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("emm: Extended Service Request too short: %d bytes", len(data))
	}

	out := &ExtendedServiceRequest{
		NASKeySetIdentifier: (data[0] >> 4) & 0x07,
		ServiceType:         data[0] & 0x0F,
	}

	offset := 1
	mobileIDLen := int(data[offset])
	offset++
	if offset+mobileIDLen > len(data) {
		return nil, fmt.Errorf("emm: Extended Service Request mobile identity truncated")
	}

	out.MobileIdentity = append([]byte(nil), data[offset:offset+mobileIDLen]...)
	if len(out.MobileIdentity) == 0 {
		return nil, fmt.Errorf("emm: Extended Service Request missing mobile identity")
	}
	out.IdentityType = out.MobileIdentity[0] & 0x07

	switch out.IdentityType {
	case IdentityTypeTMSI:
		if len(out.MobileIdentity) < 5 {
			return nil, fmt.Errorf("emm: Extended Service Request TMSI too short: %d", len(out.MobileIdentity))
		}
		out.MTMSI = binary.BigEndian.Uint32(out.MobileIdentity[1:5])
	case IdentityTypeGUTI:
		guti, err := decodeGUTI(out.MobileIdentity)
		if err != nil {
			return nil, err
		}
		out.GUTI = guti
		out.MTMSI = guti.MTMSI
	default:
		return nil, fmt.Errorf("emm: Extended Service Request unsupported identity type %d", out.IdentityType)
	}

	// Optional IEs: type 1 TV (high nibble IEI, e.g. CSFB response 0xB-,
	// device properties 0xD-) take one octet; the rest are TLV. A malformed
	// tail is ignored: the mandatory part has already been decoded.
	offset += mobileIDLen
	for offset < len(data) {
		iei := data[offset]
		if iei&0x80 != 0 {
			offset++
			continue
		}
		if offset+1 >= len(data) {
			break
		}
		l := int(data[offset+1])
		if offset+2+l > len(data) {
			break
		}
		if iei == 0x57 {
			if st, err := DecodeEPSBearerContextStatus(data[offset+2 : offset+2+l]); err == nil {
				out.EPSBearerStatus = st
			}
		}
		offset += 2 + l
	}

	return out, nil
}
