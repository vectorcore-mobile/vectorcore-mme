package main

import (
	s11client "github.com/vectorcore/mme/internal/gtpv2/s11"
	"github.com/vectorcore/mme/internal/s1ap"
)

// The S1AP server finds optional S11 features by type assertion; these fail
// the build if the real client or server stops providing them.
var (
	_ s1ap.S11BearerCommander              = (*s11client.Client)(nil)
	_ s11client.DeleteBearerFailureHandler = (*s1ap.Server)(nil)
)
