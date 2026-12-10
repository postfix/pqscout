package targets

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/postfix/pqscout/internal/model"
)

func TestLoadCLIURIsAndSchemelessDefaults(t *testing.T) {
	res, err := Load([]string{
		"Example.COM.",
		"https://API.Example.COM.:8443?sni=Edge.Example.COM.",
		"tls://[2001:DB8::1]:443?sni=v6.example.com",
		"smtps://mail.example.com",
		"smtp://mx.example.com",
		"imaps://imap.example.com",
		"imap://imap.example.com",
		"pop3s://pop.example.com",
		"pop3://pop.example.com",
		"ldaps://ldap.example.com",
		"ldap://ldap.example.com",
		"ftps://ftp.example.com",
		"ftp://ftp.example.com",
		"ssh://bastion.example.com?sni=ignored.example.com",
		"host.example.com:22",
		"host.example.com:25",
		"host.example.com:587",
		"host.example.com:110",
		"host.example.com:143",
		"host.example.com:389",
		"host.example.com:21",
		"host.example.com:9443",
	}, "", "")
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	want := []model.Target{
		{Host: "example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "example.com", Source: "cli"},
		{Host: "api.example.com", Port: 8443, Protocol: model.ProtocolTLS, SNI: "edge.example.com", Source: "cli"},
		{Host: "2001:db8::1", Port: 443, Protocol: model.ProtocolTLS, SNI: "v6.example.com", Source: "cli"},
		{Host: "mail.example.com", Port: 465, Protocol: model.ProtocolTLS, SNI: "mail.example.com", Source: "cli"},
		{Host: "mx.example.com", Port: 25, Protocol: model.ProtocolSMTP, SNI: "mx.example.com", Source: "cli"},
		{Host: "imap.example.com", Port: 993, Protocol: model.ProtocolTLS, SNI: "imap.example.com", Source: "cli"},
		{Host: "imap.example.com", Port: 143, Protocol: model.ProtocolIMAP, SNI: "imap.example.com", Source: "cli"},
		{Host: "pop.example.com", Port: 995, Protocol: model.ProtocolTLS, SNI: "pop.example.com", Source: "cli"},
		{Host: "pop.example.com", Port: 110, Protocol: model.ProtocolPOP3, SNI: "pop.example.com", Source: "cli"},
		{Host: "ldap.example.com", Port: 636, Protocol: model.ProtocolTLS, SNI: "ldap.example.com", Source: "cli"},
		{Host: "ldap.example.com", Port: 389, Protocol: model.ProtocolLDAP, SNI: "ldap.example.com", Source: "cli"},
		{Host: "ftp.example.com", Port: 990, Protocol: model.ProtocolTLS, SNI: "ftp.example.com", Source: "cli"},
		{Host: "ftp.example.com", Port: 21, Protocol: model.ProtocolFTP, SNI: "ftp.example.com", Source: "cli"},
		{Host: "bastion.example.com", Port: 22, Protocol: model.ProtocolSSH, SNI: "", Source: "cli"},
		{Host: "host.example.com", Port: 22, Protocol: model.ProtocolSSH, SNI: "", Source: "cli"},
		{Host: "host.example.com", Port: 25, Protocol: model.ProtocolSMTP, SNI: "host.example.com", Source: "cli"},
		{Host: "host.example.com", Port: 587, Protocol: model.ProtocolSMTP, SNI: "host.example.com", Source: "cli"},
		{Host: "host.example.com", Port: 110, Protocol: model.ProtocolPOP3, SNI: "host.example.com", Source: "cli"},
		{Host: "host.example.com", Port: 143, Protocol: model.ProtocolIMAP, SNI: "host.example.com", Source: "cli"},
		{Host: "host.example.com", Port: 389, Protocol: model.ProtocolLDAP, SNI: "host.example.com", Source: "cli"},
		{Host: "host.example.com", Port: 21, Protocol: model.ProtocolFTP, SNI: "host.example.com", Source: "cli"},
		{Host: "host.example.com", Port: 9443, Protocol: model.ProtocolTLS, SNI: "host.example.com", Source: "cli"},
	}

	if !reflect.DeepEqual(res.Targets, want) {
		t.Fatalf("Targets mismatch:\ngot:  %+v\nwant: %+v", res.Targets, want)
	}
	if res.SkippedNmapPorts != 0 {
		t.Fatalf("SkippedNmapPorts = %d, want 0", res.SkippedNmapPorts)
	}
}

func TestLoadCLIRejections(t *testing.T) {
	badInputs := []string{
		"",
		"http://example.com",
		"192.0.2.0/24",
		"*.example.com",
		"example.com:0",
		"example.com:70000",
		"example.com?sni=192.0.2.1",
		"example.com?sni=*.example.com",
		"example.com?sni=",
		"example.com?foo=bar",
	}
	for _, in := range badInputs {
		_, err := Load([]string{in}, "", "")
		if !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("Load(%q) error = %v, want ErrInvalidTarget", in, err)
		}
	}
}

func TestLoadTargetsFileAliasesCommentsAndCaps(t *testing.T) {
	dir := t.TempDir()
	targetsPath := filepath.Join(dir, "targets.txt")
	content := strings.Join([]string{
		"",
		"   # leading comment",
		"mail.example.com imaps",
		"mail.example.com:8465 smtps",
		"192.0.2.10 tls vhost.example.com.",
		"192.0.2.11 tls",
		"[2001:db8::2]:22 ssh",
		"https://portal.example.com:8443?sni=Portal.Example.COM",
		"bare.example.com",
		"bare.example.com", // duplicate should be deduplicated
	}, "\n")
	if err := os.WriteFile(targetsPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Load([]string{"https://bare.example.com"}, targetsPath, "")
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	want := []model.Target{
		{Host: "bare.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "bare.example.com", Source: "cli"},
		{Host: "mail.example.com", Port: 993, Protocol: model.ProtocolTLS, SNI: "mail.example.com", Source: "file"},
		{Host: "mail.example.com", Port: 8465, Protocol: model.ProtocolTLS, SNI: "mail.example.com", Source: "file"},
		{Host: "192.0.2.10", Port: 443, Protocol: model.ProtocolTLS, SNI: "vhost.example.com", Source: "file"},
		{Host: "192.0.2.11", Port: 443, Protocol: model.ProtocolTLS, SNI: "", Source: "file", InitWarnings: []string{"missing_sni_hostname"}},
		{Host: "2001:db8::2", Port: 22, Protocol: model.ProtocolSSH, SNI: "", Source: "file"},
		{Host: "portal.example.com", Port: 8443, Protocol: model.ProtocolTLS, SNI: "portal.example.com", Source: "file"},
	}

	if !reflect.DeepEqual(res.Targets, want) {
		t.Fatalf("Targets mismatch:\ngot:  %+v\nwant: %+v", res.Targets, want)
	}

	// Oversized (> 1 MiB) targets file rejected.
	bigPath := filepath.Join(dir, "big.txt")
	if err := os.WriteFile(bigPath, make([]byte, maxTargetsFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(nil, bigPath, ""); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("oversized targets file error = %v, want ErrInvalidTarget", err)
	}

	// Bad column syntax rejected.
	badPath := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(badPath, []byte("example.com tls sni.example.com extra\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(nil, badPath, ""); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("4-column targets file error = %v, want ErrInvalidTarget", err)
	}
}

func TestLoadNmapXMLAndEmptyRejection(t *testing.T) {
	dir := t.TempDir()
	xmlPath := filepath.Join(dir, "scan.xml")
	nmapXML := `<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="00:11:22:33:44:55" addrtype="mac"/>
    <address addr="192.0.2.50" addrtype="ipv4"/>
    <hostnames>
      <hostname name="192-0-2-50.ptr.example.net." type="PTR"/>
      <hostname name="App.Example.COM." type="user"/>
    </hostnames>
    <ports>
      <port protocol="udp" portid="443"><state state="open"/><service name="https"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
      <port protocol="tcp" portid="443"><state state="closed"/><service name="https"/></port>
      <port protocol="tcp" portid="8443"><state state="open"/><service name="https-alt"/></port>
      <port protocol="tcp" portid="636"><state state="open"/><service name="ldapssl"/></port>
      <port protocol="tcp" portid="587"><state state="open"/><service name="submission"/></port>
      <port protocol="tcp" portid="2525"><state state="open"/><service name="smtp" tunnel="ssl"/></port>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
    </ports>
  </host>
  <host>
    <address addr="2001:db8::99" addrtype="ipv6"/>
    <hostnames>
      <hostname name="*.wildcard.bad" type="PTR"/>
      <hostname name="2001:db8::99" type="PTR"/>
      <hostname name="bad host!" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="993"><state state="open"/></port>
      <port protocol="tcp" portid="3306"><state state="open"/></port>
      <port protocol="tcp" portid="2222"><state state="open"/></port>
    </ports>
  </host>
</nmaprun>`
	if err := os.WriteFile(xmlPath, []byte(nmapXML), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Load(nil, "", xmlPath)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	want := []model.Target{
		{Host: "192.0.2.50", Port: 8443, Protocol: model.ProtocolTLS, SNI: "app.example.com", Source: "nmap_xml"},
		{Host: "192.0.2.50", Port: 636, Protocol: model.ProtocolTLS, SNI: "app.example.com", Source: "nmap_xml"},
		{Host: "192.0.2.50", Port: 587, Protocol: model.ProtocolSMTP, SNI: "app.example.com", Source: "nmap_xml"},
		{Host: "192.0.2.50", Port: 2525, Protocol: model.ProtocolTLS, SNI: "app.example.com", Source: "nmap_xml"},
		{Host: "192.0.2.50", Port: 22, Protocol: model.ProtocolSSH, SNI: "", Source: "nmap_xml"},
		{Host: "2001:db8::99", Port: 993, Protocol: model.ProtocolTLS, SNI: "", Source: "nmap_xml", InitWarnings: []string{"missing_sni_hostname"}},
	}

	if !reflect.DeepEqual(res.Targets, want) {
		t.Fatalf("Targets mismatch:\ngot:  %+v\nwant: %+v", res.Targets, want)
	}
	// Open TCP ports skipped: 80 (http), 3306 (no service, not whitelisted), 2222 (no service, not whitelisted).
	if res.SkippedNmapPorts != 3 {
		t.Fatalf("SkippedNmapPorts = %d, want 3", res.SkippedNmapPorts)
	}

	// Empty invocation returns ErrNoTargets.
	if _, err := Load(nil, "", ""); !errors.Is(err, ErrNoTargets) {
		t.Fatalf("empty Load error = %v, want ErrNoTargets", err)
	}

	// Empty nmap XML with only skipped port returns ErrNoTargets with SkippedNmapPorts preserved.
	onlySkippedXML := filepath.Join(dir, "skipped.xml")
	if err := os.WriteFile(onlySkippedXML, []byte(`<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>`), 0o600); err != nil {
		t.Fatal(err)
	}
	skippedRes, err := Load(nil, "", onlySkippedXML)
	if !errors.Is(err, ErrNoTargets) || skippedRes.SkippedNmapPorts != 1 {
		t.Fatalf("only-skipped nmap Load = (%+v, %v), want SkippedNmapPorts=1 and ErrNoTargets", skippedRes, err)
	}
}

func TestLoadEdgeCasesAndServiceMatrix(t *testing.T) {
	dir := t.TempDir()

	// IPv4/IPv6 CLI edge cases: bare IPv6, bracketed IPv6 without port, IP TLS warning vs IP SSH no warning.
	res, err := Load([]string{
		"192.0.2.1",
		"192.0.2.2?sni=VHost.Example.COM.",
		"ssh://192.0.2.3",
		"[2001:db8::1]",
		"2001:db8::2",
	}, "", "")
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	want := []model.Target{
		{Host: "192.0.2.1", Port: 443, Protocol: model.ProtocolTLS, SNI: "", Source: "cli", InitWarnings: []string{"missing_sni_hostname"}},
		{Host: "192.0.2.2", Port: 443, Protocol: model.ProtocolTLS, SNI: "vhost.example.com", Source: "cli"},
		{Host: "192.0.2.3", Port: 22, Protocol: model.ProtocolSSH, SNI: "", Source: "cli"},
		{Host: "2001:db8::1", Port: 443, Protocol: model.ProtocolTLS, SNI: "", Source: "cli", InitWarnings: []string{"missing_sni_hostname"}},
		{Host: "2001:db8::2", Port: 443, Protocol: model.ProtocolTLS, SNI: "", Source: "cli", InitWarnings: []string{"missing_sni_hostname"}},
	}
	if !reflect.DeepEqual(res.Targets, want) {
		t.Fatalf("Targets mismatch:\ngot:  %+v\nwant: %+v", res.Targets, want)
	}

	// nmap XML PTR fallback + all whitelisted ports without <service> + all STARTTLS/TLS services.
	xmlPath := filepath.Join(dir, "matrix.xml")
	matrixXML := `<nmaprun>
  <host>
    <address addr="198.51.100.10" addrtype="ipv4"/>
    <hostnames>
      <hostname name="ptr.example.net." type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="21"><state state="open"/></port>
      <port protocol="tcp" portid="22"><state state="open"/></port>
      <port protocol="tcp" portid="25"><state state="open"/></port>
      <port protocol="tcp" portid="110"><state state="open"/></port>
      <port protocol="tcp" portid="143"><state state="open"/></port>
      <port protocol="tcp" portid="389"><state state="open"/></port>
      <port protocol="tcp" portid="443"><state state="open"/></port>
      <port protocol="tcp" portid="465"><state state="open"/></port>
      <port protocol="tcp" portid="587"><state state="open"/></port>
      <port protocol="tcp" portid="636"><state state="open"/></port>
      <port protocol="tcp" portid="990"><state state="open"/></port>
      <port protocol="tcp" portid="995"><state state="open"/></port>
      <port protocol="tcp" portid="8443"><state state="open"/></port>
      <port protocol="tcp" portid="1025"><state state="open"/><service name="smtp"/></port>
      <port protocol="tcp" portid="1143"><state state="open"/><service name="imap"/></port>
      <port protocol="tcp" portid="1110"><state state="open"/><service name="pop3"/></port>
      <port protocol="tcp" portid="1389"><state state="open"/><service name="ldap"/></port>
      <port protocol="tcp" portid="1021"><state state="open"/><service name="ftp"/></port>
      <port protocol="tcp" portid="1465"><state state="open"/><service name="smtps"/></port>
      <port protocol="tcp" portid="1993"><state state="open"/><service name="imaps"/></port>
      <port protocol="tcp" portid="1995"><state state="open"/><service name="pop3s"/></port>
      <port protocol="tcp" portid="1636"><state state="open"/><service name="ldaps"/></port>
      <port protocol="tcp" portid="1990"><state state="open"/><service name="ftps"/></port>
    </ports>
  </host>
</nmaprun>`
	if err := os.WriteFile(xmlPath, []byte(matrixXML), 0o600); err != nil {
		t.Fatal(err)
	}
	matrixRes, err := Load(nil, "", xmlPath)
	if err != nil {
		t.Fatalf("matrix Load() error = %v", err)
	}
	if len(matrixRes.Targets) != 23 {
		t.Fatalf("got %d targets, want 23", len(matrixRes.Targets))
	}
	for _, tgt := range matrixRes.Targets {
		if tgt.Protocol == model.ProtocolSSH {
			if tgt.SNI != "" {
				t.Errorf("SSH target %+v has non-empty SNI", tgt)
			}
		} else if tgt.SNI != "ptr.example.net" {
			t.Errorf("target %+v SNI = %q, want ptr.example.net", tgt, tgt.SNI)
		}
	}

	// Reject malformed XML, missing files, invalid hostnames, bracketed non-IPv6.
	badXML := filepath.Join(dir, "bad.xml")
	if err := os.WriteFile(badXML, []byte("<nmaprun><unclosed>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(nil, "", badXML); !errors.Is(err, ErrInvalidTarget) {
		t.Errorf("malformed XML error = %v, want ErrInvalidTarget", err)
	}
	if _, err := Load(nil, filepath.Join(dir, "missing.txt"), ""); !errors.Is(err, ErrInvalidTarget) {
		t.Errorf("missing targets file error = %v, want ErrInvalidTarget", err)
	}
	if _, err := Load([]string{"[example.com]:443"}, "", ""); !errors.Is(err, ErrInvalidTarget) {
		t.Errorf("bracketed hostname error = %v, want ErrInvalidTarget", err)
	}
	if _, err := Load([]string{"foo..bar"}, "", ""); !errors.Is(err, ErrInvalidTarget) {
		t.Errorf("double-dot hostname error = %v, want ErrInvalidTarget", err)
	}
}

func TestLoadIKETargetsAndNmapUDP(t *testing.T) {
	dir := t.TempDir()

	res, err := Load([]string{
		"ike://vpn.example.com",
		"ike-natt://vpn.example.com",
		"ike://192.0.2.10:1500",
		"vpn2.example.com:500",
		"vpn2.example.com:4500",
	}, "", "")
	if err != nil {
		t.Fatalf("Load IKE URIs error = %v", err)
	}
	want := []model.Target{
		{Host: "vpn.example.com", Port: 500, Protocol: model.ProtocolIKE, Source: "cli"},
		{Host: "vpn.example.com", Port: 4500, Protocol: model.ProtocolIKENATT, Source: "cli"},
		{Host: "192.0.2.10", Port: 1500, Protocol: model.ProtocolIKE, Source: "cli"},
		{Host: "vpn2.example.com", Port: 500, Protocol: model.ProtocolIKE, Source: "cli"},
		{Host: "vpn2.example.com", Port: 4500, Protocol: model.ProtocolIKENATT, Source: "cli"},
	}
	if !reflect.DeepEqual(res.Targets, want) {
		t.Fatalf("IKE Targets mismatch:\ngot:  %+v\nwant: %+v", res.Targets, want)
	}

	// Nmap XML UDP 500/4500 (both named services and absent <service>).
	xmlPath := filepath.Join(dir, "ike.xml")
	ikeXML := `<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.0.2.77" addrtype="ipv4"/>
    <hostnames><hostname name="gw.example.com" type="user"/></hostnames>
    <ports>
      <port protocol="udp" portid="500"><state state="open"/><service name="isakmp"/></port>
      <port protocol="udp" portid="4500"><state state="open"/><service name="nat-t-ike"/></port>
      <port protocol="udp" portid="53"><state state="open"/><service name="domain"/></port>
    </ports>
  </host>
  <host>
    <address addr="192.0.2.78" addrtype="ipv4"/>
    <ports>
      <port protocol="udp" portid="500"><state state="open"/></port>
      <port protocol="udp" portid="4500"><state state="open"/></port>
    </ports>
  </host>
</nmaprun>`
	if err := os.WriteFile(xmlPath, []byte(ikeXML), 0o600); err != nil {
		t.Fatal(err)
	}
	nmapRes, err := Load(nil, "", xmlPath)
	if err != nil {
		t.Fatalf("Load IKE nmap XML error = %v", err)
	}
	wantNmap := []model.Target{
		{Host: "192.0.2.77", Port: 500, Protocol: model.ProtocolIKE, Source: "nmap_xml"},
		{Host: "192.0.2.77", Port: 4500, Protocol: model.ProtocolIKENATT, Source: "nmap_xml"},
		{Host: "192.0.2.78", Port: 500, Protocol: model.ProtocolIKE, Source: "nmap_xml"},
		{Host: "192.0.2.78", Port: 4500, Protocol: model.ProtocolIKENATT, Source: "nmap_xml"},
	}
	if !reflect.DeepEqual(nmapRes.Targets, wantNmap) {
		t.Fatalf("Nmap IKE Targets mismatch:\ngot:  %+v\nwant: %+v", nmapRes.Targets, wantNmap)
	}

	// QUIC / HTTP3 targets (CLI URIs + nmap UDP quic/http3).
	qRes, err := Load([]string{
		"quic://edge.example.com",
		"http3://edge.example.com:8443",
		"h3://192.0.2.90",
	}, "", "")
	if err != nil {
		t.Fatalf("Load QUIC URIs error = %v", err)
	}
	wantQUIC := []model.Target{
		{Host: "edge.example.com", Port: 443, Protocol: model.ProtocolQUIC, SNI: "edge.example.com", Source: "cli"},
		{Host: "edge.example.com", Port: 8443, Protocol: model.ProtocolQUIC, SNI: "edge.example.com", Source: "cli"},
		{Host: "192.0.2.90", Port: 443, Protocol: model.ProtocolQUIC, SNI: "", Source: "cli", InitWarnings: []string{"missing_sni_hostname"}},
	}
	if !reflect.DeepEqual(qRes.Targets, wantQUIC) {
		t.Fatalf("QUIC Targets mismatch:\ngot:  %+v\nwant: %+v", qRes.Targets, wantQUIC)
	}

	// DTLS and OpenVPN (UDP & TCP) targets.
	vpnRes, err := Load([]string{
		"dtls://vpn.example.com",
		"openvpn://vpn.example.com",
		"openvpn-tcp://vpn.example.com:443",
		"vpn2.example.com:1194",
	}, "", "")
	if err != nil {
		t.Fatalf("Load DTLS/OpenVPN URIs error = %v", err)
	}
	wantVPN := []model.Target{
		{Host: "vpn.example.com", Port: 443, Protocol: model.ProtocolDTLS, SNI: "vpn.example.com", Source: "cli"},
		{Host: "vpn.example.com", Port: 1194, Protocol: model.ProtocolOpenVPN, SNI: "vpn.example.com", Source: "cli"},
		{Host: "vpn.example.com", Port: 443, Protocol: model.ProtocolOpenVPNTCP, SNI: "vpn.example.com", Source: "cli"},
		{Host: "vpn2.example.com", Port: 1194, Protocol: model.ProtocolOpenVPN, SNI: "vpn2.example.com", Source: "cli"},
	}
	if !reflect.DeepEqual(vpnRes.Targets, wantVPN) {
		t.Fatalf("DTLS/OpenVPN Targets mismatch:\ngot:  %+v\nwant: %+v", vpnRes.Targets, wantVPN)
	}
}
