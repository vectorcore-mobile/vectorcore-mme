package security

import "testing"

func TestVerifyRESRequiresAChallenge(t *testing.T) {
	xres := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	for _, tc := range []struct {
		name      string
		xres, res []byte
		want      bool
	}{
		{"match", xres, xres, true},
		{"mismatch", xres, []byte{1, 2, 3, 4, 5, 6, 7, 9}, false},
		{"no XRES, empty RES", nil, []byte{}, false},
		{"no XRES, nil RES", nil, nil, false},
		{"XRES too short", []byte{1, 2, 3}, []byte{1, 2, 3}, false},
		{"XRES too long", make([]byte, 17), make([]byte, 17), false},
	} {
		if got := VerifyRES(tc.xres, tc.res); got != tc.want {
			t.Errorf("%s: VerifyRES = %v, want %v", tc.name, got, tc.want)
		}
	}
}
