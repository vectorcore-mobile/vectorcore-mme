package emm

import "fmt"

// EncodeAuthenticationRequest encodes a NAS Authentication Request.
// rand and autn are each 16 bytes. nasKSI is the key set identifier (0..6).
func EncodeAuthenticationRequest(nasKSI uint8, rand, autn []byte) ([]byte, error) {
	if len(rand) != 16 || len(autn) != 16 {
		return nil, fmt.Errorf("emm: AuthRequest: RAND and AUTN must be 16 bytes each")
	}
	b := make([]byte, 0, 35)
	b = append(b, PDEPSMobilityMgmt|SecurityHeaderPlain<<4)
	b = append(b, MsgAuthenticationRequest)
	b = append(b, nasKSI&0x07) // NAS key set identifier + spare
	b = append(b, rand...)
	// AUTN: mandatory LV field (no IEI), 1-byte length + value
	b = append(b, 0x10) // AUTN length = 16 (LV format, no IEI)
	b = append(b, autn...)
	return b, nil
}

// AuthenticationResponse holds the decoded NAS Authentication Response.
type AuthenticationResponse struct {
	RES []byte // 4..16 bytes
}

// DecodeAuthenticationResponse decodes a NAS Authentication Response body.
func DecodeAuthenticationResponse(data []byte) (*AuthenticationResponse, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("emm: AuthResponse too short: %d bytes", len(data))
	}
	resLen := int(data[0])
	if 1+resLen > len(data) {
		return nil, fmt.Errorf("emm: AuthResponse RES truncated")
	}
	return &AuthenticationResponse{RES: data[1 : 1+resLen]}, nil
}

// EncodeAuthenticationReject encodes a NAS Authentication Reject.
func EncodeAuthenticationReject() []byte {
	return []byte{
		PDEPSMobilityMgmt | SecurityHeaderPlain<<4,
		MsgAuthenticationReject,
	}
}

// IEIAuthenticationFailureParameter is the IEI of the optional
// Authentication failure parameter in Authentication Failure (TS 24.301
// §8.2.5, §9.9.3.1).
const IEIAuthenticationFailureParameter uint8 = 0x30

// AUTSLength is the length of the re-synchronisation token (TS 33.102 §6.3.3).
const AUTSLength = 14

// AuthenticationFailure is a decoded NAS Authentication Failure. AUTS is set
// only when a well-formed Authentication failure parameter is present.
type AuthenticationFailure struct {
	Cause uint8
	AUTS  []byte
}

// DecodeAuthenticationFailure decodes an Authentication Failure body (after
// the message type): EMM cause, then the optional Authentication failure
// parameter TLV. Unknown trailing IEs are ignored.
func DecodeAuthenticationFailure(data []byte) (*AuthenticationFailure, error) {
	if len(data) < 1 {
		return nil, fmt.Errorf("emm: AuthFailure missing EMM cause")
	}
	f := &AuthenticationFailure{Cause: data[0]}
	rest := data[1:]
	for len(rest) >= 2 {
		iei, l := rest[0], int(rest[1])
		if 2+l > len(rest) {
			return nil, fmt.Errorf("emm: AuthFailure IE %#x truncated", iei)
		}
		if iei == IEIAuthenticationFailureParameter {
			if l != AUTSLength {
				return nil, fmt.Errorf("emm: AuthFailure AUTS length %d, want %d", l, AUTSLength)
			}
			f.AUTS = append([]byte(nil), rest[2:2+l]...)
		}
		rest = rest[2+l:]
	}
	return f, nil
}

// EncodeAuthenticationFailure encodes a plain NAS Authentication Failure
// (UE to network). Used by tests and tools.
func EncodeAuthenticationFailure(cause uint8, auts []byte) []byte {
	b := []byte{PDEPSMobilityMgmt | SecurityHeaderPlain<<4, MsgAuthenticationFailure, cause}
	if len(auts) > 0 {
		b = append(b, IEIAuthenticationFailureParameter, byte(len(auts)))
		b = append(b, auts...)
	}
	return b
}
