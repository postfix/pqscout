package scanner

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// Backoff holds only the lane of its own IP and port: another port on the same IP
// must start while the first target sleeps in a retry backoff.
func TestRunner_BackoffHoldsOnlyIPAndPortLane(t *testing.T) {
	cfg := Config{
		Concurrency:   4,
		ProbeTimeout:  time.Second,
		TargetTimeout: 5 * time.Second,
		Resolver: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.40")}, nil
		},
	}
	otherStarted := make(chan struct{})
	var stalled atomic.Bool
	probers := map[model.Protocol]model.Prober{
		model.ProtocolTLS: stubProber{fn: func(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
			if target.Port == 443 {
				// Simulates a backoff sleep: holds the lane until the other port ran.
				select {
				case <-otherStarted:
				case <-time.After(1500 * time.Millisecond):
					stalled.Store(true)
				}
				return
			}
			close(otherStarted)
		}},
	}
	NewRunner(cfg, probers).Run(context.Background(), []model.Target{
		{Host: "lane.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "lane.example.com", Port: 8443, Protocol: model.ProtocolTLS, Source: "cli"},
	})
	if stalled.Load() {
		t.Fatal("port 8443 on the same IP was stalled behind the port 443 lane")
	}
}

// Retry dials (control probes, repeated offers) do not consume MaxProbesPerHost
// and are not counted in ProbesSent.
func TestRunner_RetryDialsNotCountedAgainstProbeBudget(t *testing.T) {
	cfg := Config{
		Concurrency:      1,
		ProbeTimeout:     time.Second,
		TargetTimeout:    time.Second,
		MaxProbesPerHost: 2,
		Resolver: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.41")}, nil
		},
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return &mockConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.41"), Port: 443}}, nil
		},
	}
	var retryErrs []error
	var budgetErr error
	probers := map[model.Protocol]model.Prober{
		model.ProtocolTLS: stubProber{fn: func(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
			for range 2 {
				c, err := dial(ctx)
				if err != nil {
					t.Errorf("regular dial failed: %v", err)
					return
				}
				_ = c.Close()
			}
			for range 3 {
				c, err := dial(WithRetry(ctx))
				retryErrs = append(retryErrs, err)
				if err == nil {
					_ = c.Close()
				}
			}
			_, budgetErr = dial(ctx)
		}},
	}
	res := NewRunner(cfg, probers).Run(context.Background(), []model.Target{
		{Host: "retry.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
	})
	for i, err := range retryErrs {
		if err != nil {
			t.Errorf("retry dial %d failed: %v", i, err)
		}
	}
	if !errors.Is(budgetErr, model.ErrProbeBudgetExceeded) {
		t.Errorf("regular dial after budget = %v, want ErrProbeBudgetExceeded", budgetErr)
	}
	if res[0].ProbesSent != 2 {
		t.Errorf("ProbesSent = %d, want 2 (retries excluded)", res[0].ProbesSent)
	}
}

// Resolve failures become a refused probe record (reason dns_error), so a down
// VPN or resolver yields unreachable endpoints and never errored ones.
func TestRunner_ResolveFailureRecordsRefusedDNSError(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"nxdomain", &net.DNSError{Err: "no such host", Name: "bad.example.com", IsNotFound: true}},
		{"enetunreach", &net.OpError{Op: "dial", Err: syscall.ENETUNREACH}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				Concurrency:   1,
				ProbeTimeout:  time.Second,
				TargetTimeout: time.Second,
				Resolver: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
					return nil, tc.err
				},
			}
			res := NewRunner(cfg, map[model.Protocol]model.Prober{}).Run(context.Background(), []model.Target{
				{Host: "bad.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
			})
			if len(res[0].Probes) != 1 {
				t.Fatalf("probes = %+v, want one resolve record", res[0].Probes)
			}
			p := res[0].Probes[0]
			if p.Stage != model.StageResolve || p.Status != model.StatusRefused {
				t.Fatalf("record = %+v, want resolve/refused", p)
			}
			if tc.name == "nxdomain" && p.Reason != model.ReasonDNSError {
				t.Errorf("reason = %q, want dns_error", p.Reason)
			}
			if c := model.Classify("tcp", res[0].Probes); c.Class != model.ClassUnreachable {
				t.Errorf("class = %q, want unreachable", c.Class)
			}
		})
	}
}

// Targets left unstarted when the run context ends are recorded as a
// target_timeout cut, not as an errored endpoint.
func TestRunner_UnstartedTargetsRecordTargetTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cfg := Config{
		Concurrency:   1,
		ProbeTimeout:  time.Second,
		TargetTimeout: time.Second,
		Resolver: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.42")}, nil
		},
	}
	probers := map[model.Protocol]model.Prober{
		model.ProtocolTLS: stubProber{fn: func(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
			cancel()
		}},
	}
	res := NewRunner(cfg, probers).Run(ctx, []model.Target{
		{Host: "a.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "a.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "b", Source: "cli"},
	})
	p := res[1].Probes
	if len(p) != 1 || p[0].Status != model.StatusTimeout || p[0].Reason != model.ReasonTargetTimeout {
		t.Fatalf("unstarted target probes = %+v, want one timeout/target_timeout record", p)
	}
}
