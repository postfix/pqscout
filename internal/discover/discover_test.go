package discover

import (
	"bytes"
	"context"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/portscan"
)

func TestParseSubdomainText(t *testing.T) {
	raw := `
	{"name_value": "*.api.example.com\nwww.example.com"}
	mail.example.com,192.0.2.1
	unrelated.other.org
	bad host.example.com
	`
	got := ParseSubdomainText(raw, "example.com")
	want := []string{"api.example.com", "mail.example.com", "www.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseSubdomainText = %v, want %v", got, want)
	}
}

func TestParseDNSXJSON(t *testing.T) {
	raw := strings.Join([]string{
		`{"host":"www.example.com","a":["192.0.2.10","10.0.0.5"]}`,
		`{"host":"api.example.com","a":["192.0.2.10"]}`,
		`{"host":"internal.example.com","a":["192.168.1.1","100.64.0.1"]}`,
		`{"host":"v6.example.com","aaaa":["2001:db8::1"]}`,
	}, "\n")

	got := ParseDNSXJSON(strings.NewReader(raw))
	want := map[string][]string{
		"192.0.2.10":  {"api.example.com", "www.example.com"},
		"2001:db8::1": {"v6.example.com"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseDNSXJSON = %v, want %v", got, want)
	}
}

func TestIsGlobalPublicIP(t *testing.T) {
	if !IsGlobalPublicIP(netip.MustParseAddr("104.16.132.229")) {
		t.Errorf("expected Cloudflare public IP to be global public")
	}
	for _, priv := range []string{"10.0.0.1", "172.16.0.1", "192.168.1.1", "127.0.0.1", "100.64.1.1", "169.254.1.1", "::1", "fe80::1"} {
		if IsGlobalPublicIP(netip.MustParseAddr(priv)) {
			t.Errorf("expected %s to NOT be global public", priv)
		}
	}
}

func TestRunPipeline_WithHooks(t *testing.T) {
	var progress bytes.Buffer
	targets, stats, err := Run(context.Background(), Options{
		Domains:     []string{"example.com"},
		IncludeQUIC: true,
		Progress:    &progress,
		EnumerateFunc: func(_ context.Context, _ string) ([]string, string, error) {
			return []string{"www.example.com", "api.example.com"}, "mock-subfinder", nil
		},
		ResolveFunc: func(_ context.Context, _ []string) (map[string][]string, string, error) {
			return map[string][]string{
				"192.0.2.10": {"api.example.com", "www.example.com"},
			}, "mock-dnsx", nil
		},
		PortScanFunc: func(_ context.Context, ips []string, _ portscan.Config) (map[string][]int, error) {
			return map[string][]int{
				"192.0.2.10": {22, 443},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	if stats.SubdomainsFound != 3 || stats.UniquePublicIPs != 1 {
		t.Errorf("unexpected stats: %+v", stats)
	}
	// Port 22 -> 1 SSH target (deduplicated per IP);
	// Port 443 -> 2 TLS targets (api + www) + 2 QUIC targets (api + www) = 5 total.
	if len(targets) != 5 {
		t.Fatalf("len(targets) = %d, want 5: %+v", len(targets), targets)
	}

	sshCount, tlsCount, quicCount := 0, 0, 0
	for _, tgt := range targets {
		if tgt.Source != "discover" {
			t.Errorf("target source = %q, want discover", tgt.Source)
		}
		switch tgt.Protocol {
		case model.ProtocolSSH:
			sshCount++
			if tgt.SNI != "" {
				t.Errorf("SSH target should not have SNI: %+v", tgt)
			}
		case model.ProtocolTLS:
			tlsCount++
		case model.ProtocolQUIC:
			quicCount++
		}
	}
	if sshCount != 1 || tlsCount != 2 || quicCount != 2 {
		t.Errorf("counts ssh=%d tls=%d quic=%d, want 1/2/2", sshCount, tlsCount, quicCount)
	}
}

func TestRun_FunnelCountsUniqueNamesNotMappings(t *testing.T) {
	_, stats, err := Run(context.Background(), Options{
		Domains: []string{"example.com"},
		EnumerateFunc: func(_ context.Context, _ string) ([]string, string, error) {
			return []string{"a.example.com", "b.example.com", "gone.example.com"}, "mock", nil
		},
		// b resolves to two IPs: 3 mappings but only 2 unique resolved names.
		ResolveFunc: func(_ context.Context, _ []string) (map[string][]string, string, error) {
			return map[string][]string{
				"192.0.2.10": {"a.example.com", "b.example.com"},
				"192.0.2.11": {"b.example.com"},
			}, "mock", nil
		},
		PortScanFunc: func(_ context.Context, _ []string, _ portscan.Config) (map[string][]int, error) {
			return map[string][]int{"192.0.2.10": {443}, "192.0.2.11": nil}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// names: a, b, gone + the root domain itself = 4.
	if stats.SubdomainsFound != 4 || stats.ResolvedNames != 2 || stats.LiveHosts != 3 ||
		stats.UniquePublicIPs != 2 || stats.IPsWithOpenPorts != 1 || stats.OpenEndpoints != 2 {
		t.Fatalf("stats = %+v", stats)
	}
}
