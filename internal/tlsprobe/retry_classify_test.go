package tlsprobe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/starttls"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// One row per output status of the removed `default => rate_limited` branch.
func TestClassifyProbeFailure_OutputStatuses(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	cases := []struct {
		name         string
		ctx          context.Context
		ph           phase
		err          error
		wantKind     failKind
		wantStatus   model.ProbeStatus
		wantReason   model.Reason
		wantThrottle model.ThrottleEvidence
	}{
		{"eof is closed_by_peer", context.Background(), phaseIO, io.EOF, fClosed, model.StatusClosedByPeer, model.ReasonClosedByPeer, ""},
		{"garbage is unsupported", context.Background(), phaseIO, fmt.Errorf("%w: unexpected record type 72", errMalformedTLS), fProto, model.StatusUnsupported, model.ReasonUnsupportedService, ""},
		{"oversized record is unsupported", context.Background(), phaseIO, errRecordTooLarge, fProto, model.StatusUnsupported, model.ReasonUnsupportedService, ""},
		{"reset is retried by the ladder", context.Background(), phaseIO, &net.OpError{Op: "read", Err: syscall.ECONNRESET}, fReset, "", "", ""},
		{"unexpected eof is a reset", context.Background(), phaseIO, io.ErrUnexpectedEOF, fReset, "", "", ""},
		{"io timeout", context.Background(), phaseIO, &net.OpError{Op: "read", Err: timeoutErr{}}, fIOTimeout, model.StatusTimeout, model.ReasonIOTimeout, ""},
		{"connect timeout", context.Background(), phaseDial, &net.OpError{Op: "dial", Err: timeoutErr{}}, fDialTimeout, model.StatusTimeout, model.ReasonConnectTimeout, ""},
		{"421 greeting is throttle evidence", context.Background(), phaseDial, fmt.Errorf("%w: smtp greeting code 421", starttls.ErrTransientThrottle), fThrottle, "", "", model.ThrottleBye421},
		{"4xx to STARTTLS is throttle evidence", context.Background(), phaseDial, fmt.Errorf("%w: smtp starttls code 454", starttls.ErrTransientThrottle), fThrottle, "", "", model.ThrottleStartTLS4xx},
		{"starttls unsupported", context.Background(), phaseDial, fmt.Errorf("%w: no STARTTLS", starttls.ErrSTARTTLSUnsupported), fUnsupported, model.StatusUnsupported, model.ReasonUnsupportedService, ""},
		{"ENETUNREACH is refused", context.Background(), phaseDial, &net.OpError{Op: "dial", Err: syscall.ENETUNREACH}, fRefused, model.StatusRefused, model.ReasonRefused, ""},
		{"EHOSTUNREACH is refused", context.Background(), phaseDial, &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}, fRefused, model.StatusRefused, model.ReasonRefused, ""},
		{"resolve failure is refused dns_error", context.Background(), phaseDial, &net.DNSError{Err: "no such host", Name: "x"}, fRefused, model.StatusRefused, model.ReasonDNSError, ""},
		{"probe budget is a cut", context.Background(), phaseDial, model.ErrProbeBudgetExceeded, fCut, model.StatusTimeout, model.ReasonProbeBudget, ""},
		{"circuit open is a cut", context.Background(), phaseDial, model.ErrCircuitOpen, fCut, model.StatusThrottled, model.ReasonCircuitOpen, ""},
		{"dead context is a target_timeout cut", cancelled, phaseIO, &net.OpError{Op: "read", Err: timeoutErr{}}, fCut, model.StatusTimeout, model.ReasonTargetTimeout, ""},
		{"unknown failure is error, never rate_limited", context.Background(), phaseIO, errors.New("boom"), fError, model.StatusError, model.ReasonProbeError, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := classifyProbeFailure(tc.ctx, tc.ph, tc.err)
			if f.kind != tc.wantKind || f.status != tc.wantStatus || f.reason != tc.wantReason || f.throttle != tc.wantThrottle {
				t.Fatalf("got kind=%v status=%q reason=%q throttle=%q; want kind=%v status=%q reason=%q throttle=%q",
					f.kind, f.status, f.reason, f.throttle, tc.wantKind, tc.wantStatus, tc.wantReason, tc.wantThrottle)
			}
		})
	}
}

// A fatal TLS alert is `rejected` with reason tls_alert and the alert code in
// evidence; close_notify is a clean close, not an alert.
func TestClassifyAlert(t *testing.T) {
	for _, desc := range []uint8{40, 70, 71, 80, 120} {
		f, ok := classifyAlert(ServerResponse{AlertLevel: 2, AlertDesc: desc})
		if !ok || f.kind != fAlert || f.status != model.StatusRejected || f.reason != model.ReasonTLSAlert {
			t.Fatalf("alert %d: got %+v ok=%v", desc, f, ok)
		}
		if want := fmt.Sprintf("alert=%d", desc); f.evidence != want {
			t.Errorf("alert %d evidence = %q, want %q", desc, f.evidence, want)
		}
	}
	f, ok := classifyAlert(ServerResponse{AlertLevel: 1, AlertDesc: 0})
	if !ok || f.kind != fClosed || f.status != model.StatusClosedByPeer || f.reason != model.ReasonClosedByPeer {
		t.Fatalf("close_notify: got %+v ok=%v", f, ok)
	}
	if _, ok := classifyAlert(ServerResponse{HandshakeVersion: VersionTLS13}); ok {
		t.Fatal("a ServerHello is not an alert")
	}
}
