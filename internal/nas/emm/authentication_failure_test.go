package emm

import (
	"bytes"
	"testing"
)

func TestDecodeAuthenticationFailure(t *testing.T) {
	auts := bytes.Repeat([]byte{0x5A}, AUTSLength)
	for _, tc := range []struct {
		name    string
		body    []byte
		cause   uint8
		auts    []byte
		wantErr bool
	}{
		{name: "MAC failure", body: []byte{CauseMACFailure}, cause: CauseMACFailure},
		{name: "synch failure with AUTS", body: append([]byte{CauseSynchFailure, 0x30, 14}, auts...), cause: CauseSynchFailure, auts: auts},
		{name: "synch failure without AUTS", body: []byte{CauseSynchFailure}, cause: CauseSynchFailure},
		{name: "unknown trailing IE skipped", body: append([]byte{CauseSynchFailure, 0x77, 1, 0xFF, 0x30, 14}, auts...), cause: CauseSynchFailure, auts: auts},
		{name: "empty", body: nil, wantErr: true},
		{name: "AUTS wrong length", body: append([]byte{CauseSynchFailure, 0x30, 13}, auts[:13]...), wantErr: true},
		{name: "AUTS truncated", body: append([]byte{CauseSynchFailure, 0x30, 14}, auts[:5]...), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := DecodeAuthenticationFailure(tc.body)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", f)
				}
				return
			}
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if f.Cause != tc.cause || !bytes.Equal(f.AUTS, tc.auts) {
				t.Fatalf("got cause %d AUTS %x, want %d %x", f.Cause, f.AUTS, tc.cause, tc.auts)
			}
		})
	}
}

func TestEncodeAuthenticationFailureRoundTrip(t *testing.T) {
	auts := bytes.Repeat([]byte{0x11}, AUTSLength)
	pdu := EncodeAuthenticationFailure(CauseSynchFailure, auts)
	if pdu[0] != 0x07 || pdu[1] != MsgAuthenticationFailure {
		t.Fatalf("header %x", pdu[:2])
	}
	f, err := DecodeAuthenticationFailure(pdu[2:])
	if err != nil || f.Cause != CauseSynchFailure || !bytes.Equal(f.AUTS, auts) {
		t.Fatalf("round trip: %+v %v", f, err)
	}
}
