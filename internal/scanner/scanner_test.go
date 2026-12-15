package scanner

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

type stubProber struct {
	fn func(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult)
}

func (p stubProber) Probe(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
	p.fn(ctx, dial, target, out)
}

func TestRunner_InitWarningsDeterministicOrderAndDNSError(t *testing.T) {
	var dialCalls atomic.Int32
	cfg := Config{
		Concurrency:      4,
		ProbeTimeout:     time.Second,
		TargetTimeout:    2 * time.Second,
		MaxProbesPerHost: 10,
		Resolver: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			switch host {
			case "bad.example.com":
				return nil, errors.New("no such host")
			case "good1.example.com":
				return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
			case "good2.example.com":
				return []netip.Addr{netip.MustParseAddr("192.0.2.2")}, nil
			default:
				return nil, errors.New("unexpected host")
			}
		},
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCalls.Add(1)
			return nil, errors.New("not used in stub prober")
		},
	}

	probers := map[model.Protocol]model.Prober{
		model.ProtocolTLS: stubProber{fn: func(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
			if target.Host == "bad.example.com" {
				t.Errorf("prober must not be called for DNS-failed host %s", target.Host)
			}
			out.TLS = &model.TLSResult{NegotiatedVersion: "TLS 1.3"}
		}},
	}

	targets := []model.Target{
		{Host: "good1.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "good1.example.com", Source: "cli", InitWarnings: []string{"init_warn_1"}},
		{Host: "bad.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "bad.example.com", Source: "cli", InitWarnings: []string{"init_warn_dns"}},
		{Host: "good2.example.com", Port: 8443, Protocol: model.ProtocolTLS, SNI: "good2.example.com", Source: "cli"},
	}

	runner := NewRunner(cfg, probers)
	results := runner.Run(context.Background(), targets)

	if len(results) != len(targets) {
		t.Fatalf("len(results) = %d, want %d", len(results), len(targets))
	}
	for i, want := range targets {
		if results[i].Target.Host != want.Host || results[i].Target.Port != want.Port {
			t.Errorf("results[%d].Target = %s:%d, want %s:%d", i, results[i].Target.Host, results[i].Target.Port, want.Host, want.Port)
		}
		// Ensure zero policy evaluation.
		if results[i].Grade.Overall != "" || results[i].Grade.KEXHNDL.Status != "" {
			t.Errorf("results[%d].Grade unexpectedly populated: %+v", i, results[i].Grade)
		}
	}

	if len(results[0].Warnings) != 1 || results[0].Warnings[0] != "init_warn_1" {
		t.Errorf("results[0].Warnings = %v, want [init_warn_1]", results[0].Warnings)
	}
	if results[0].TLS == nil || results[0].TLS.NegotiatedVersion != "TLS 1.3" {
		t.Errorf("results[0].TLS = %+v, want TLS 1.3", results[0].TLS)
	}

	if results[1].Error == nil || results[1].Error.Code != "dns_error" || results[1].Error.Stage != "resolve" {
		t.Errorf("results[1].Error = %+v, want dns_error/resolve", results[1].Error)
	}
	if len(results[1].Warnings) != 1 || results[1].Warnings[0] != "init_warn_dns" {
		t.Errorf("results[1].Warnings = %v, want [init_warn_dns]", results[1].Warnings)
	}
	if results[1].ScannedAt.IsZero() {
		t.Errorf("results[1].ScannedAt is zero")
	}
	if dialCalls.Load() != 0 {
		t.Errorf("dialCalls = %d, want 0", dialCalls.Load())
	}
}

func TestRunner_BoundedDNSPreResolutionAndIPLiteralBypass(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var resolverCalls atomic.Int32

	cfg := Config{
		Concurrency:      2,
		ProbeTimeout:     40 * time.Millisecond,
		TargetTimeout:    time.Second,
		MaxProbesPerHost: 5,
		Resolver: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			resolverCalls.Add(1)
			cur := inFlight.Add(1)
			defer inFlight.Add(-1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			if host == "slow-dns.example.com" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			time.Sleep(15 * time.Millisecond)
			return []netip.Addr{netip.MustParseAddr("192.0.2.50")}, nil
		},
	}

	probers := map[model.Protocol]model.Prober{
		model.ProtocolTLS: stubProber{fn: func(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
			out.TLS = &model.TLSResult{NegotiatedVersion: "TLS 1.3"}
		}},
	}

	targets := []model.Target{
		{Host: "192.0.2.99", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "2001:db8::1", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "a.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "b.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "c.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "slow-dns.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
	}

	results := NewRunner(cfg, probers).Run(context.Background(), targets)
	if resolverCalls.Load() != 4 {
		t.Errorf("resolverCalls = %d, want 4 (IP literals should bypass DNS)", resolverCalls.Load())
	}
	if maxInFlight.Load() > 2 {
		t.Errorf("maxInFlight DNS lookups = %d, want <= 2", maxInFlight.Load())
	}
	if results[5].Error == nil || results[5].Error.Code != "dns_error" {
		t.Errorf("slow-dns Error = %+v, want dns_error", results[5].Error)
	}
}

func TestRunner_FairIPLaneSchedulingAndTargetTimeoutStartsOnAcquisition(t *testing.T) {
	var lane1Active atomic.Int32
	var lane1Max atomic.Int32
	v1Started := make(chan struct{})
	siblingStarted := make(chan struct{})

	cfg := Config{
		Concurrency:      2,
		ProbeTimeout:     500 * time.Millisecond,
		TargetTimeout:    90 * time.Millisecond,
		MaxProbesPerHost: 5,
		Resolver: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			switch host {
			case "sibling.example.com":
				return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
			default:
				// Return IPs in varying order to verify canonical sorted IP-set lane grouping.
				if host == "v2.example.com" {
					return []netip.Addr{netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.10")}, nil
				}
				return []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11")}, nil
			}
		},
	}

	probers := map[model.Protocol]model.Prober{
		model.ProtocolTLS: stubProber{fn: func(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
			if target.Host == "sibling.example.com" {
				close(siblingStarted)
				out.TLS = &model.TLSResult{NegotiatedVersion: "TLS 1.3"}
				return
			}
			cur := lane1Active.Add(1)
			defer lane1Active.Add(-1)
			for {
				prev := lane1Max.Load()
				if cur <= prev || lane1Max.CompareAndSwap(prev, cur) {
					break
				}
			}
			if target.Host == "v1.example.com" {
				close(v1Started)
				select {
				case <-siblingStarted:
				case <-ctx.Done():
					out.Error = &model.EndpointError{Code: "timeout", Stage: "tls_handshake", Message: ctx.Err().Error()}
					return
				}
			}
			// 45ms per co-hosted vhost -> 3 * 45ms = 135ms > 90ms TargetTimeout,
			// so v3 succeeds only if TargetTimeout begins upon lane acquisition.
			select {
			case <-time.After(45 * time.Millisecond):
			case <-ctx.Done():
				out.Error = &model.EndpointError{Code: "timeout", Stage: "tls_handshake", Message: ctx.Err().Error()}
				return
			}
			out.TLS = &model.TLSResult{NegotiatedVersion: "TLS 1.3"}
		}},
	}

	targets := []model.Target{
		{Host: "v1.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "v2.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "v3.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "sibling.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
	}

	results := NewRunner(cfg, probers).Run(context.Background(), targets)
	if lane1Max.Load() != 1 {
		t.Errorf("lane1Max active targets = %d, want 1", lane1Max.Load())
	}
	for i, res := range results {
		if res.Error != nil {
			t.Errorf("results[%d] (%s) unexpected error: %+v", i, res.Target.Host, res.Error)
		}
		if res.TLS == nil {
			t.Errorf("results[%d] (%s) TLS result nil", i, res.Target.Host)
		}
	}
}

type mockConn struct {
	net.Conn
	remoteAddr net.Addr
	deadline   time.Time
}

func (c *mockConn) RemoteAddr() net.Addr { return c.remoteAddr }
func (c *mockConn) Close() error         { return nil }
func (c *mockConn) SetDeadline(t time.Time) error {
	c.deadline = t
	return nil
}

func TestRunner_PacedDialerHappyEyeballsPinningAndPerHostDelay(t *testing.T) {
	var dialAddrs []string
	var dialTimes []time.Time

	// Use real loopback listener for default Dialer test too.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	tcpPort := ln.Addr().(*net.TCPAddr).Port

	// Part A: default Dialer (nil) against localhost loopback.
	defaultRes := NewRunner(Config{
		Concurrency:      1,
		ProbeTimeout:     time.Second,
		TargetTimeout:    2 * time.Second,
		MaxProbesPerHost: 5,
		Resolver: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	}, map[model.Protocol]model.Prober{
		model.ProtocolTLS: stubProber{fn: func(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
			for range 2 {
				c, err := dial(ctx)
				if err != nil {
					t.Errorf("default dial failed: %v", err)
					return
				}
				_ = c.Close()
			}
		}},
	}).Run(context.Background(), []model.Target{
		{Host: "localhost", Port: tcpPort, Protocol: model.ProtocolTLS, Source: "cli"},
	})
	if defaultRes[0].Error != nil {
		t.Fatalf("defaultRes error: %+v", defaultRes[0].Error)
	}
	if defaultRes[0].ResolvedIP == "" {
		t.Errorf("defaultRes[0].ResolvedIP is empty, want pinned IP")
	}
	if defaultRes[0].ProbesSent != 2 {
		t.Errorf("defaultRes[0].ProbesSent = %d, want 2", defaultRes[0].ProbesSent)
	}

	// Part B: Happy Eyeballs pinning (probe #1 host:port -> pins conn.RemoteAddr() -> probes 2..3 resolved_ip:port) + PerHostDelay.
	const perHostDelay = 30 * time.Millisecond
	cfg := Config{
		Concurrency:      1,
		PerHostDelay:     perHostDelay,
		ProbeTimeout:     time.Second,
		TargetTimeout:    2 * time.Second,
		MaxProbesPerHost: 10,
		Resolver: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
		},
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialAddrs = append(dialAddrs, addr)
			dialTimes = append(dialTimes, time.Now())
			return &mockConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443}}, nil
		},
	}

	probers := map[model.Protocol]model.Prober{
		model.ProtocolTLS: stubProber{fn: func(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
			for range 3 {
				c, err := dial(ctx)
				if err != nil {
					t.Errorf("dial failed: %v", err)
					return
				}
				_ = c.Close()
			}
		}},
	}

	results := NewRunner(cfg, probers).Run(context.Background(), []model.Target{
		{Host: "dual.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "cohosted.example.com", Port: 8443, Protocol: model.ProtocolTLS, Source: "cli"},
	})

	if results[0].ResolvedIP != "203.0.113.7" {
		t.Errorf("results[0].ResolvedIP = %q, want 203.0.113.7", results[0].ResolvedIP)
	}
	if results[0].ProbesSent != 3 || results[1].ProbesSent != 3 {
		t.Errorf("ProbesSent = (%d, %d), want (3, 3)", results[0].ProbesSent, results[1].ProbesSent)
	}
	wantAddrs := []string{
		"dual.example.com:443",
		"203.0.113.7:443",
		"203.0.113.7:443",
		"cohosted.example.com:8443",
		"203.0.113.7:8443",
		"203.0.113.7:8443",
	}
	if len(dialAddrs) != len(wantAddrs) {
		t.Fatalf("dialAddrs = %v, want %v", dialAddrs, wantAddrs)
	}
	for i := range wantAddrs {
		if dialAddrs[i] != wantAddrs[i] {
			t.Errorf("dialAddrs[%d] = %q, want %q", i, dialAddrs[i], wantAddrs[i])
		}
	}
	for i := 1; i < len(dialTimes); i++ {
		gap := dialTimes[i].Sub(dialTimes[i-1])
		// Allow timer jitter (10ms, macOS CI runners drift ~3ms) while ensuring strict pacing across both targets sharing IP.
		if gap < perHostDelay-10*time.Millisecond {
			t.Errorf("dial gap[%d] = %v, want >= %v", i, gap, perHostDelay)
		}
	}
}

func TestRunner_ProbeBudgetAndSocketDeadline(t *testing.T) {
	var dialedCount atomic.Int32
	var conns []*mockConn

	cfg := Config{
		Concurrency:      1,
		ProbeTimeout:     200 * time.Millisecond,
		TargetTimeout:    500 * time.Millisecond,
		MaxProbesPerHost: 2,
		Resolver: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.30")}, nil
		},
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialedCount.Add(1)
			c := &mockConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.30"), Port: 443}}
			conns = append(conns, c)
			return c, nil
		},
	}

	var gotErr error
	probers := map[model.Protocol]model.Prober{
		model.ProtocolTLS: stubProber{fn: func(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
			// Probe 1: full ProbeTimeout (200ms), since TargetTimeout is 500ms.
			c1, err := dial(ctx)
			if err != nil {
				t.Errorf("probe 1 failed: %v", err)
				return
			}
			_ = c1.Close()

			// Probe 2: caller passes shorter deadline (40ms < 200ms ProbeTimeout); conn.SetDeadline must clamp to it.
			shortCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
			defer cancel()
			before := time.Now()
			c2, err := dial(shortCtx)
			if err != nil {
				t.Errorf("probe 2 failed: %v", err)
				return
			}
			_ = c2.Close()
			if dl := c2.(*mockConn).deadline; dl.IsZero() || dl.After(before.Add(100*time.Millisecond)) {
				t.Errorf("probe 2 deadline = %v (before=%v), expected clamped <= ~40ms", dl, before)
			}

			// Probe 3: must fail with ErrProbeBudgetExceeded without dialing.
			_, gotErr = dial(ctx)
		}},
	}

	results := NewRunner(cfg, probers).Run(context.Background(), []model.Target{
		{Host: "budget.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
	})

	if !errors.Is(gotErr, model.ErrProbeBudgetExceeded) {
		t.Errorf("probe 3 err = %v, want model.ErrProbeBudgetExceeded", gotErr)
	}
	if results[0].ProbesSent != 2 {
		t.Errorf("ProbesSent = %d, want 2", results[0].ProbesSent)
	}
	if dialedCount.Load() != 2 {
		t.Errorf("dialedCount = %d, want 2", dialedCount.Load())
	}
	if len(conns) != 2 || conns[0].deadline.IsZero() {
		t.Errorf("probe 1 deadline not applied: conns=%v", conns)
	}
}

func TestRunner_CircuitBreakerIsolationResetAndIgnoredErrors(t *testing.T) {
	const targetIP = "192.0.2.40"

	t.Run("3 strikes open circuit and isolate sibling port", func(t *testing.T) {
		var port443Dials atomic.Int32
		var port22Dials atomic.Int32

		cfg := Config{
			Concurrency:      1,
			ProbeTimeout:     200 * time.Millisecond,
			TargetTimeout:    2 * time.Second,
			MaxProbesPerHost: 10,
			Resolver: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr(targetIP)}, nil
			},
			Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, _ := net.SplitHostPort(addr)
				if port == "443" {
					port443Dials.Add(1)
					return nil, errors.New("connection refused")
				}
				port22Dials.Add(1)
				return &mockConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP(targetIP), Port: 22}}, nil
			},
		}

		var got443Errs []error
		var got22Err error
		probers := map[model.Protocol]model.Prober{
			model.ProtocolTLS: stubProber{fn: func(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
				for range 5 {
					_, err := dial(ctx)
					got443Errs = append(got443Errs, err)
				}
			}},
			model.ProtocolSSH: stubProber{fn: func(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
				c, err := dial(ctx)
				got22Err = err
				if c != nil {
					_ = c.Close()
				}
			}},
		}

		targets := []model.Target{
			{Host: targetIP, Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
			{Host: targetIP, Port: 22, Protocol: model.ProtocolSSH, Source: "cli"},
		}
		NewRunner(cfg, probers).Run(context.Background(), targets)

		if port443Dials.Load() != 3 {
			t.Errorf("port443Dials = %d, want 3 (4th and 5th blocked by circuit breaker)", port443Dials.Load())
		}
		if len(got443Errs) != 5 || !errors.Is(got443Errs[3], model.ErrCircuitOpen) || !errors.Is(got443Errs[4], model.ErrCircuitOpen) {
			t.Errorf("got443Errs = %v, want ErrCircuitOpen on attempts 4 and 5", got443Errs)
		}
		if got22Err != nil || port22Dials.Load() != 1 {
			t.Errorf("sibling port 22 affected: err=%v dials=%d", got22Err, port22Dials.Load())
		}
	})

	t.Run("reset on success and ignore context.Canceled and target timeout", func(t *testing.T) {
		var dialAttempt atomic.Int32
		cfg := Config{
			Concurrency:      1,
			ProbeTimeout:     200 * time.Millisecond,
			TargetTimeout:    2 * time.Second,
			MaxProbesPerHost: 20,
			Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
				n := dialAttempt.Add(1)
				switch {
				case n <= 2:
					return nil, errors.New("dial fail 1-2")
				case n == 3:
					// Success resets breaker to 0.
					return &mockConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP(targetIP), Port: 443}}, nil
				case n == 4:
					// Simulate Dialer returning context.Canceled (should not strike).
					return nil, context.Canceled
				case n <= 6:
					// 2 more real dial failures (total consecutive = 2, still < 3).
					return nil, errors.New("dial fail after reset")
				default:
					return &mockConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP(targetIP), Port: 443}}, nil
				}
			},
		}

		var errs []error
		probers := map[model.Protocol]model.Prober{
			model.ProtocolTLS: stubProber{fn: func(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
				for i := range 7 {
					if i == 4 {
						// Also test caller deadline expiry (TargetTimeout simulation) does not strike.
						expiredCtx, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Millisecond))
						_, _ = dial(expiredCtx)
						cancel()
					}
					c, err := dial(ctx)
					errs = append(errs, err)
					if c != nil {
						_ = c.Close()
					}
				}
			}},
		}

		NewRunner(cfg, probers).Run(context.Background(), []model.Target{
			{Host: targetIP, Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		})

		// Attempt 7 (index 6) should succeed because breaker reset on attempt 3 and ignored cancellation/deadline.
		if len(errs) != 7 || errs[6] != nil {
			t.Errorf("attempt 7 err = %v (all=%v), want nil (circuit should NOT be open)", errs[6], errs)
		}
	})
}

func TestRunner_ContextCancellationAndEdgeCases(t *testing.T) {
	// Empty targets returns empty slice without panic.
	if got := NewRunner(Config{}, nil).Run(context.Background(), nil); len(got) != 0 {
		t.Fatalf("empty targets len = %d, want 0", len(got))
	}

	// Missing prober records protocol_error without panic.
	resMissing := NewRunner(Config{Concurrency: 1}, map[model.Protocol]model.Prober{}).Run(
		context.Background(),
		[]model.Target{{Host: "192.0.2.1", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"}},
	)
	if resMissing[0].Error == nil || resMissing[0].Error.Code != "protocol_error" {
		t.Errorf("missing prober Error = %+v, want protocol_error", resMissing[0].Error)
	}

	// Context cancellation wakes waiting scheduler and PerHostDelay promptly.
	ctx, cancel := context.WithCancel(context.Background())
	firstStarted := make(chan struct{})
	cfg := Config{
		Concurrency:      1,
		PerHostDelay:     5 * time.Second,
		ProbeTimeout:     time.Second,
		TargetTimeout:    5 * time.Second,
		MaxProbesPerHost: 5,
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return &mockConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.77"), Port: 443}}, nil
		},
	}
	probers := map[model.Protocol]model.Prober{
		model.ProtocolTLS: stubProber{fn: func(pCtx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
			if target.Port == 443 {
				close(firstStarted)
			}
			// First probe succeeds; second probe blocks in PerHostDelay until cancelled.
			c, err := dial(pCtx)
			if err != nil {
				out.Error = &model.EndpointError{Code: "dial_error", Stage: "tls_handshake", Message: err.Error()}
				return
			}
			_ = c.Close()
			_, err = dial(pCtx)
			if err != nil {
				out.Error = &model.EndpointError{Code: "dial_error", Stage: "tls_handshake", Message: err.Error()}
			}
		}},
	}

	targets := []model.Target{
		{Host: "192.0.2.77", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "192.0.2.77", Port: 8443, Protocol: model.ProtocolTLS, Source: "cli"},
	}

	go func() {
		<-firstStarted
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	results := NewRunner(cfg, probers).Run(ctx, targets)
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Fatalf("Run took %v after cancel, want < 1s", elapsed)
	}
	for i, r := range results {
		if r.Error == nil {
			t.Errorf("results[%d].Error = nil, want cancellation error", i)
		}
	}
}

func TestRunner_PreResolveDeduplicatesByHostnameAndCapsConcurrency(t *testing.T) {
	var mu sync.Mutex
	counts := make(map[string]int)
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32

	cfg := Config{
		Concurrency:      64,
		ProbeTimeout:     time.Second,
		TargetTimeout:    2 * time.Second,
		MaxProbesPerHost: 5,
		Resolver: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			cur := inFlight.Add(1)
			defer inFlight.Add(-1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			mu.Lock()
			counts[host]++
			mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			if host == "bad.example.com" {
				return nil, errors.New("nxdomain")
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.88")}, nil
		},
	}

	probers := map[model.Protocol]model.Prober{
		model.ProtocolTLS:  stubProber{fn: func(_ context.Context, _ model.DialFunc, _ model.Target, out *model.EndpointResult) { out.TLS = &model.TLSResult{} }},
		model.ProtocolSMTP: stubProber{fn: func(_ context.Context, _ model.DialFunc, _ model.Target, out *model.EndpointResult) { out.TLS = &model.TLSResult{} }},
		model.ProtocolSSH:  stubProber{fn: func(_ context.Context, _ model.DialFunc, _ model.Target, out *model.EndpointResult) { out.SSH = &model.SSHResult{} }},
	}

	// Build 40 unique hostnames plus duplicate ports on shared.example.com and bad.example.com.
	targets := []model.Target{
		{Host: "shared.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "shared.example.com", Port: 8443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "shared.example.com", Port: 25, Protocol: model.ProtocolSMTP, Source: "cli"},
		{Host: "bad.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "bad.example.com", Port: 22, Protocol: model.ProtocolSSH, Source: "cli"},
	}
	for i := range 38 {
		targets = append(targets, model.Target{
			Host:     "h" + string(rune('a'+(i/26))) + string(rune('a'+(i%26))) + ".example.com",
			Port:     443,
			Protocol: model.ProtocolTLS,
			Source:   "cli",
		})
	}

	results := NewRunner(cfg, probers).Run(context.Background(), targets)
	if len(results) != len(targets) {
		t.Fatalf("len(results) = %d, want %d", len(results), len(targets))
	}

	if got := counts["shared.example.com"]; got != 1 {
		t.Errorf("shared.example.com lookup count = %d, want 1", got)
	}
	if got := counts["bad.example.com"]; got != 1 {
		t.Errorf("bad.example.com lookup count = %d, want 1", got)
	}
	for i := range 3 {
		if results[i].Error != nil || results[i].TLS == nil {
			t.Errorf("shared target[%d] failed unexpectedly: %+v", i, results[i].Error)
		}
	}
	for i := 3; i < 5; i++ {
		if results[i].Error == nil || results[i].Error.Code != "dns_error" {
			t.Errorf("bad target[%d] Error = %+v, want dns_error", i, results[i].Error)
		}
	}
	if maxInFlight.Load() > defaultMaxDNSConcurrency {
		t.Errorf("maxInFlight DNS lookups = %d, want <= %d", maxInFlight.Load(), defaultMaxDNSConcurrency)
	}
}

func startMockDNSServer(t *testing.T, answers map[string][4]byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket udp: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 17 {
				continue
			}
			// Parse QNAME starting at offset 12.
			off := 12
			var labels []string
			for off < n {
				l := int(buf[off])
				off++
				if l == 0 {
					break
				}
				if off+l > n {
					off = n
					break
				}
				labels = append(labels, strings.ToLower(string(buf[off:off+l])))
				off += l
			}
			if off+4 > n {
				continue
			}
			qtype := binary.BigEndian.Uint16(buf[off : off+2])
			qEnd := off + 4
			qname := strings.Join(labels, ".")

			resp := make([]byte, 0, 64)
			resp = append(resp, buf[0], buf[1]) // ID
			ip, found := answers[qname]
			if !found {
				// NXDOMAIN (RCODE=3), ANCOUNT=0
				resp = append(resp, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:qEnd]...)
			} else if qtype == 1 {
				// A record hit
				resp = append(resp, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:qEnd]...)
				resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
				resp = append(resp, ip[:]...)
			} else {
				// NODATA for AAAA (RCODE=0, ANCOUNT=0)
				resp = append(resp, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:qEnd]...)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})
	return pc.LocalAddr().String()
}

func TestNewDirectResolver_MockUDPAndFallback(t *testing.T) {
	srvAddr := startMockDNSServer(t, map[string][4]byte{
		"direct.example.test": {198, 51, 100, 42},
	})

	var fallbackCalls atomic.Int32
	resolver := newDirectResolverWithFallback([]string{srvAddr}, func(_ context.Context, _, host string) ([]netip.Addr, error) {
		fallbackCalls.Add(1)
		if host == "internal.corp" {
			return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil
		}
		return nil, errors.New("not found")
	})

	// 1. Direct DNS server answers without calling fallback.
	addrs, err := resolver(context.Background(), "ip", "direct.example.test")
	if err != nil {
		t.Fatalf("direct lookup failed: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("198.51.100.42") {
		t.Fatalf("direct addrs = %v, want [198.51.100.42]", addrs)
	}
	if fallbackCalls.Load() != 0 {
		t.Errorf("fallbackCalls = %d, want 0 for direct hit", fallbackCalls.Load())
	}

	// 2. NXDOMAIN from direct server falls back for internal/etc-hosts name.
	addrs, err = resolver(context.Background(), "ip", "internal.corp")
	if err != nil {
		t.Fatalf("fallback lookup failed: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("10.20.30.40") {
		t.Fatalf("fallback addrs = %v, want [10.20.30.40]", addrs)
	}
	if fallbackCalls.Load() != 1 {
		t.Errorf("fallbackCalls = %d, want 1", fallbackCalls.Load())
	}

	// 3. Real NewDirectResolver resolves direct hit AND falls back to net.DefaultResolver for localhost.
	pubResolver := NewDirectResolver([]string{srvAddr})
	addrs, err = pubResolver(context.Background(), "ip", "direct.example.test")
	if err != nil || len(addrs) != 1 || addrs[0] != netip.MustParseAddr("198.51.100.42") {
		t.Fatalf("NewDirectResolver direct = (%v, %v), want [198.51.100.42]", addrs, err)
	}
	localAddrs, err := pubResolver(context.Background(), "ip", "localhost")
	if err != nil || len(localAddrs) == 0 {
		t.Fatalf("NewDirectResolver localhost fallback = (%v, %v), want loopback", localAddrs, err)
	}

	// 4. Runner with nil Resolver and explicit DNSServers uses NewDirectResolver automatically.
	var dialedAddr string
	res := NewRunner(Config{
		Concurrency:      2,
		ProbeTimeout:     time.Second,
		TargetTimeout:    2 * time.Second,
		MaxProbesPerHost: 2,
		DNSServers:       []string{srvAddr},
		Dialer: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialedAddr = addr
			return &mockConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP("198.51.100.42"), Port: 443}}, nil
		},
	}, map[model.Protocol]model.Prober{
		model.ProtocolTLS: stubProber{fn: func(ctx context.Context, dial model.DialFunc, _ model.Target, out *model.EndpointResult) {
			c, err := dial(ctx)
			if err != nil {
				out.Error = &model.EndpointError{Code: "dial_error", Stage: "tls_handshake", Message: err.Error()}
				return
			}
			_ = c.Close()
			out.TLS = &model.TLSResult{NegotiatedVersion: "TLS 1.3"}
		}},
	}).Run(context.Background(), []model.Target{
		{Host: "direct.example.test", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
	})
	if res[0].Error != nil || res[0].ResolvedIP != "198.51.100.42" || dialedAddr != "direct.example.test:443" {
		t.Fatalf("unexpected Runner result with DNSServers: res=%+v dialedAddr=%q", res[0], dialedAddr)
	}

	// 5. Verify direct resolver threshold selection logic (>8 unique hosts switches to direct resolver).
	r := NewRunner(Config{}, nil)
	if r.shouldUseDirectResolver(8) {
		t.Errorf("shouldUseDirectResolver(8) = true, want false")
	}
	if !r.shouldUseDirectResolver(9) {
		t.Errorf("shouldUseDirectResolver(9) = false, want true")
	}
}

func TestRunner_ProgressAndCompletion(t *testing.T) {
	var progress bytes.Buffer
	cfg := Config{
		Concurrency:      2,
		ProbeTimeout:     time.Second,
		TargetTimeout:    2 * time.Second,
		MaxProbesPerHost: 2,
		Progress:         &progress,
		ProgressInterval: 10 * time.Millisecond,
		Resolver: func(_ context.Context, _, host string) ([]netip.Addr, error) {
			if host == "bad.example.test" {
				return nil, errors.New("nxdomain")
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		},
	}

	probers := map[model.Protocol]model.Prober{
		model.ProtocolTLS: stubProber{fn: func(_ context.Context, _ model.DialFunc, _ model.Target, out *model.EndpointResult) {
			time.Sleep(25 * time.Millisecond)
			out.TLS = &model.TLSResult{NegotiatedVersion: "TLS 1.3"}
		}},
	}

	targets := []model.Target{
		{Host: "bad.example.test", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "good1.example.test", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "good2.example.test", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "good3.example.test", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
		{Host: "good4.example.test", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
	}

	runner := NewRunner(cfg, probers)
	results := runner.Run(context.Background(), targets)
	if len(results) != len(targets) {
		t.Fatalf("len(results) = %d, want %d", len(results), len(targets))
	}

	out := progress.String()
	if strings.ContainsAny(out, "\r\x1b") {
		t.Errorf("non-TTY progress output must not contain CR or ANSI escapes:\n%q", out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected >= 2 progress lines (periodic + completion), got %d:\n%s", len(lines), out)
	}

	hasPeriodic := false
	for _, line := range lines[:len(lines)-1] {
		if strings.HasPrefix(line, "[scan] ") && strings.Contains(line, "/5 (") && strings.Contains(line, "%, ") && strings.Contains(line, "/s, ETA ") {
			hasPeriodic = true
			break
		}
	}
	if !hasPeriodic {
		t.Errorf("missing periodic progress line with percentage, rate, and ETA:\n%s", out)
	}

	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, "[scan] completed 5/5 endpoints in ") || !strings.Contains(last, "/s)") {
		t.Errorf("last line = %q, want prefix %q and rate", last, "[scan] completed 5/5 endpoints in ")
	}

	// Empty target list must emit no progress output.
	var emptyBuf bytes.Buffer
	NewRunner(Config{Progress: &emptyBuf, ProgressInterval: 10 * time.Millisecond}, probers).Run(context.Background(), nil)
	if emptyBuf.Len() != 0 {
		t.Errorf("expected empty progress for 0 targets, got %q", emptyBuf.String())
	}
}

func TestIsTerminalWriter(t *testing.T) {
	var buf bytes.Buffer
	if isTerminalWriter(&buf) {
		t.Errorf("isTerminalWriter(bytes.Buffer) = true, want false")
	}
	if isTerminalWriter(nil) {
		t.Errorf("isTerminalWriter(nil) = true, want false")
	}
	var nilFile *os.File
	if isTerminalWriter(nilFile) {
		t.Errorf("isTerminalWriter((*os.File)(nil)) = true, want false")
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() {
		_ = r.Close()
		_ = w.Close()
	}()
	if isTerminalWriter(w) {
		t.Errorf("isTerminalWriter(pipe) = true, want false")
	}

	tmpPath := filepath.Join(t.TempDir(), "progress.log")
	f, err := os.Create(tmpPath)
	if err != nil {
		t.Fatalf("os.Create: %v", err)
	}
	defer func() { _ = f.Close() }()
	if isTerminalWriter(f) {
		t.Errorf("isTerminalWriter(regular file) = true, want false")
	}

	if err := f.Close(); err == nil && isTerminalWriter(f) {
		t.Errorf("isTerminalWriter(closed file) = true, want false")
	}
}

func TestProgressLineWriter_TTYAndNonTTY(t *testing.T) {
	t.Run("tty", func(t *testing.T) {
		var buf bytes.Buffer
		pw := progressLineWriter{w: &buf, tty: true}
		pw.write(false, "[scan] 1/4 (25.0%%, 10.0/s, ETA 300ms)")
		pw.write(false, "[scan] 2/4 (50.0%%, 10.0/s, ETA 200ms)")
		pw.write(true, "[scan] completed 4/4 endpoints in 400ms (10.0/s)")

		want := "\r\033[2K[scan] 1/4 (25.0%, 10.0/s, ETA 300ms)" +
			"\r\033[2K[scan] 2/4 (50.0%, 10.0/s, ETA 200ms)" +
			"\r\033[2K[scan] completed 4/4 endpoints in 400ms (10.0/s)\n"
		if got := buf.String(); got != want {
			t.Errorf("tty output mismatch:\ngot:  %q\nwant: %q", got, want)
		}
	})

	t.Run("non-tty", func(t *testing.T) {
		var buf bytes.Buffer
		pw := progressLineWriter{w: &buf, tty: false}
		pw.write(false, "[scan] 1/4 (25.0%%, 10.0/s, ETA 300ms)")
		pw.write(true, "[scan] completed 4/4 endpoints in 400ms (10.0/s)")

		got := buf.String()
		if strings.ContainsAny(got, "\r\x1b") {
			t.Errorf("non-tty output must not contain CR or ANSI escapes: %q", got)
		}
		want := "[scan] 1/4 (25.0%, 10.0/s, ETA 300ms)\n[scan] completed 4/4 endpoints in 400ms (10.0/s)\n"
		if got != want {
			t.Errorf("non-tty output mismatch:\ngot:  %q\nwant: %q", got, want)
		}
	})
}

type notifyWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
	ch  chan struct{}
}

func (nw *notifyWriter) Write(p []byte) (int, error) {
	nw.mu.Lock()
	n, err := nw.buf.Write(p)
	nw.mu.Unlock()
	select {
	case nw.ch <- struct{}{}:
	default:
	}
	return n, err
}

func (nw *notifyWriter) String() string {
	nw.mu.Lock()
	defer nw.mu.Unlock()
	return nw.buf.String()
}

func TestStartProgressReporter_TTY(t *testing.T) {
	nw := &notifyWriter{ch: make(chan struct{}, 1)}
	var completed atomic.Int64
	stop := startProgressReporterWithMode(nw, true, 4, &completed, 10*time.Millisecond)
	select {
	case <-nw.ch:
	case <-time.After(2 * time.Second):
		stop()
		t.Fatal("timed out waiting for periodic progress tick")
	}
	completed.Store(4)
	stop()

	out := nw.String()
	if !strings.HasPrefix(out, "\r\033[2K[scan] ") {
		t.Fatalf("expected TTY output to start with CR+EL2+[scan], got %q", out)
	}
	if !strings.Contains(out, ", ETA ") {
		t.Errorf("expected periodic TTY tick with ETA in %q", out)
	}
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Errorf("expected exactly one trailing newline in TTY mode, got %q", out)
	}
	if !strings.Contains(out, "\r\033[2K[scan] completed 4/4 endpoints in ") {
		t.Errorf("missing TTY completion line in %q", out)
	}
}
