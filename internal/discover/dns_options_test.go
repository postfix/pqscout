package discover

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/portscan"
)

const mockAnswerIP = "93.184.216.34"

// startMockDNS answers every A query with mockAnswerIP after delay, counting queries
// and the peak number in flight.
func startMockDNS(t *testing.T, delay time.Duration) (addr string, queries, peak *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	queries, peak = new(atomic.Int32), new(atomic.Int32)
	var inflight atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			go func() {
				queries.Add(1)
				cur := inflight.Add(1)
				for p := peak.Load(); cur > p && !peak.CompareAndSwap(p, cur); p = peak.Load() {
				}
				time.Sleep(delay)
				inflight.Add(-1)
				if len(q) < 12 {
					return
				}
				// Echo header+question only (drop any EDNS OPT), flag as response, append one A record.
				end := 12
				for end < len(q) && q[end] != 0 {
					end += int(q[end]) + 1
				}
				end += 5 // root label + QTYPE + QCLASS
				if end > len(q) {
					return
				}
				resp := append([]byte(nil), q[:end]...)
				binary.BigEndian.PutUint16(resp[10:], 0) // ARCOUNT
				binary.BigEndian.PutUint16(resp[2:], 0x8180)
				binary.BigEndian.PutUint16(resp[6:], 1) // ANCOUNT
				resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
				resp = append(resp, net.ParseIP(mockAnswerIP).To4()...)
				_, _ = pc.WriteTo(resp, from)
			}()
		}
	}()
	return pc.LocalAddr().String(), queries, peak
}

// noDNSX hides any installed dnsx so the builtin resolver is exercised.
func noDNSX(t *testing.T) {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())
}

func hostsN(n int) []string {
	hs := make([]string, n)
	for i := range hs {
		hs[i] = "h" + string(rune('a'+i)) + ".example.com"
	}
	return hs
}

func TestResolveHosts_UsesOperatorDNSServers(t *testing.T) {
	noDNSX(t)
	addr, queries, _ := startMockDNS(t, 0)
	// First server is undialable, so the dial callback must fall through to the mock.
	got, method, err := ResolveHosts(context.Background(), []string{"www.example.com"}, "256.0.0.1:53", addr)
	if err != nil || method != "builtin-dns" {
		t.Fatalf("method=%q err=%v, want builtin-dns", method, err)
	}
	want := map[string][]string{mockAnswerIP: {"www.example.com"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if queries.Load() == 0 {
		t.Error("mock resolver received no queries; --dns-servers was ignored")
	}
}

func TestResolveHostsWithConcurrency_CapsInFlightQueries(t *testing.T) {
	noDNSX(t)
	addr, queries, peak := startMockDNS(t, 60*time.Millisecond)
	got, _, _ := ResolveHostsWithConcurrency(context.Background(), hostsN(8), 2, []string{addr})
	if n := len(got[mockAnswerIP]); n != 8 {
		t.Fatalf("resolved %d hosts, want 8", n)
	}
	if p := peak.Load(); p < 1 || p > 2 {
		t.Errorf("peak in-flight queries = %d (of %d), want 1..2", p, queries.Load())
	}
}

func TestResolveHostsWithConcurrency_DefaultIsUncappedBelow200(t *testing.T) {
	noDNSX(t)
	addr, _, peak := startMockDNS(t, 100*time.Millisecond)
	ResolveHostsWithConcurrency(context.Background(), hostsN(8), 0, []string{addr})
	if p := peak.Load(); p < 3 {
		t.Errorf("peak in-flight = %d, want >=3 with default concurrency", p)
	}
}

func TestResolveHosts_BareIPDefaultsToPort53(t *testing.T) {
	noDNSX(t)
	// 192.0.2.1 (TEST-NET-1) is bare: it must be dialed as :53 without error, so
	// resolution fails on timeout rather than a malformed-address dial error.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	got, method, err := ResolveHosts(ctx, []string{"www.example.com"}, "192.0.2.1")
	if err != nil || method != "builtin-dns" || len(got) != 0 {
		t.Errorf("got=%v method=%q err=%v, want empty builtin-dns result", got, method, err)
	}
}

func TestResolveWithDNSX_PassesServersAndThreads(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stub")
	}
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	stub := "#!/bin/sh\necho \"$@\" > '" + argsFile + "'\n" +
		"echo '{\"host\":\"www.example.com\",\"a\":[\"" + mockAnswerIP + "\"]}'\n"
	if err := os.WriteFile(filepath.Join(dir, "dnsx"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	got, method, err := ResolveHostsWithConcurrency(context.Background(), []string{"www.example.com"}, 7, []string{"10.0.0.53:53", "9.9.9.9"})
	if err != nil || method != "dnsx" {
		t.Fatalf("method=%q err=%v, want dnsx", method, err)
	}
	if !reflect.DeepEqual(got, map[string][]string{mockAnswerIP: {"www.example.com"}}) {
		t.Errorf("got %v", got)
	}
	raw, _ := os.ReadFile(argsFile)
	args := strings.TrimSpace(string(raw))
	for _, want := range []string{"-t 7", "-r 10.0.0.53:53,9.9.9.9"} {
		if !strings.Contains(args, want) {
			t.Errorf("dnsx args %q missing %q", args, want)
		}
	}

	// Defaults: no -r, 200 threads.
	if _, _, err := ResolveHosts(context.Background(), []string{"www.example.com"}); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(argsFile)
	if a := string(raw); strings.Contains(a, " -r ") || !strings.Contains(a, "-t 200") {
		t.Errorf("default dnsx args %q, want -t 200 and no -r", a)
	}
}

func TestRun_PassesDNSServersToDefaultResolver(t *testing.T) {
	noDNSX(t)
	addr, queries, _ := startMockDNS(t, 0)
	var scannedIPs []string
	_, stats, err := Run(context.Background(), Options{
		Domains:        []string{"example.com"},
		DNSServers:     []string{addr},
		DNSConcurrency: 3,
		EnumerateFunc: func(context.Context, string) ([]string, string, error) {
			return []string{"www.example.com"}, "mock", nil
		},
		PortScanFunc: func(_ context.Context, ips []string, _ portscan.Config) (map[string][]int, error) {
			scannedIPs = ips
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !reflect.DeepEqual(scannedIPs, []string{mockAnswerIP}) || stats.UniquePublicIPs != 1 || queries.Load() == 0 {
		t.Errorf("scannedIPs=%v stats=%+v queries=%d; Options.DNSServers did not reach the resolver", scannedIPs, stats, queries.Load())
	}
}
