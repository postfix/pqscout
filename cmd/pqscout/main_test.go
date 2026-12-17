package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/cloudip"
	"github.com/postfix/pqscout/internal/discover"
	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/policy"
	"github.com/postfix/pqscout/internal/portscan"
)

func init() {
	// Keep all unit tests 100% offline and fast.
	loadCloudFeedsFunc = func(context.Context, *cloudip.Detector) {}
	cloudDetectPTR = false
	cloudDetectCNAME = false
	cloudDetectHTTP = false
}

func TestVersionFlag(t *testing.T) {
	orig := version
	version = "v1.2.3-test"
	t.Cleanup(func() { version = orig })

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr.String())
	}
	if got := strings.TrimSpace(stdout.String()); got != "v1.2.3-test" {
		t.Fatalf("stdout = %q, want %q", got, "v1.2.3-test")
	}
}

func TestParseFlagsAllCombinations(t *testing.T) {
	t.Run("all_16_flags_interspersed_before_between_and_after_targets", func(t *testing.T) {
		var stderr bytes.Buffer
		args := []string{
			"--policy", "cnsa2",
			"https://a.example.com",
			"--targets", "t.txt",
			"--nmap-xml=n.xml",
			"--policy-file", "p.yaml",
			"ike://vpn.example.com",
			"--ca-bundle=ca.pem",
			"--ehlo-host", "scanner.example.com",
			"--format", "json",
			"--json-out", "out.json",
			"--md-out=out.md",
			"--html-out=out.html",
			"ssh://b.example.com:22",
			"--concurrency", "64",
			"--per-host-delay=10ms",
			"--timeout", "3s",
			"--target-timeout", "30s",
			"--max-probes-per-host=80",
			"--fail-on-warn",
			"--domain", "example.com,corp.example.org",
			"--ports=443,8443",
			"--portscanner", "naabu",
			"--portscan-rate", "250",
			"--include-quic",
			"--dns-servers", "1.1.1.1:53,8.8.8.8:53",
			"--no-cloud-detect",
			"--no-http-probe",
			"--version",
		}
		opts, pos, code, done := parseFlags(args, &stderr)
		if done || code != 0 {
			t.Fatalf("parseFlags failed: done=%v code=%d stderr=%q", done, code, stderr.String())
		}
		wantPos := []string{"https://a.example.com", "ike://vpn.example.com", "ssh://b.example.com:22"}
		if strings.Join(pos, ",") != strings.Join(wantPos, ",") {
			t.Fatalf("positional = %v, want %v", pos, wantPos)
		}
		if opts.policyName != "cnsa2" ||
			opts.targetsFile != "t.txt" ||
			opts.nmapXMLFile != "n.xml" ||
			opts.policyFile != "p.yaml" ||
			opts.caBundle != "ca.pem" ||
			opts.ehloHost != "scanner.example.com" ||
			opts.format != "json" ||
			opts.jsonOut != "out.json" ||
			opts.mdOut != "out.md" ||
			opts.htmlOut != "out.html" ||
			opts.concurrency != 64 ||
			opts.perHostDelay != 10*time.Millisecond ||
			opts.timeout != 3*time.Second ||
			opts.targetTimeout != 30*time.Second ||
			opts.maxProbesPerHost != 80 ||
			!opts.failOnWarn ||
			opts.domains != "example.com,corp.example.org" ||
			opts.ports != "443,8443" ||
			opts.portScanner != "naabu" ||
			opts.portScanRate != 250 ||
			!opts.includeQUIC ||
			opts.dnsServers != "1.1.1.1:53,8.8.8.8:53" ||
			!opts.noCloudDetect ||
			!opts.noHTTPProbe ||
			!opts.showVersion {
			t.Fatalf("unexpected parsed options: %+v", opts)
		}
	})

	t.Run("help_after_target_exits_0", func(t *testing.T) {
		var stderr bytes.Buffer
		_, _, code, done := parseFlags([]string{"example.com", "--help"}, &stderr)
		if !done || code != 0 || !strings.Contains(stderr.String(), "Usage of pqscout") {
			t.Fatalf("got done=%v code=%d stderr=%q", done, code, stderr.String())
		}
	})

	t.Run("unknown_flag_after_target_exits_3", func(t *testing.T) {
		var stderr bytes.Buffer
		_, _, code, done := parseFlags([]string{"example.com", "--bogus-flag"}, &stderr)
		if !done || code != 3 {
			t.Fatalf("got done=%v code=%d stderr=%q", done, code, stderr.String())
		}
	})

	t.Run("double_dash_stops_flag_parsing", func(t *testing.T) {
		var stderr bytes.Buffer
		opts, pos, code, done := parseFlags([]string{"--policy", "bsi-anssi", "a.example.com", "--", "--json-out", "literal"}, &stderr)
		if done || code != 0 {
			t.Fatalf("parseFlags failed: done=%v code=%d stderr=%q", done, code, stderr.String())
		}
		if opts.policyName != "bsi-anssi" || opts.jsonOut != "" {
			t.Fatalf("unexpected opts: %+v", opts)
		}
		wantPos := []string{"a.example.com", "--json-out", "literal"}
		if strings.Join(pos, ",") != strings.Join(wantPos, ",") {
			t.Fatalf("positional = %v, want %v", pos, wantPos)
		}
	})
}

func TestUsageAndConfigErrors(t *testing.T) {
	dir := t.TempDir()

	badPEM := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badPEM, []byte("not a valid pem\n"), 0o600); err != nil {
		t.Fatalf("write bad.pem: %v", err)
	}

	nonCertPEM := filepath.Join(dir, "key.pem")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	if err := os.WriteFile(nonCertPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key.pem: %v", err)
	}

	oversizedPEM := filepath.Join(dir, "oversized.pem")
	if err := os.WriteFile(oversizedPEM, bytes.Repeat([]byte("A"), (1<<20)+1), 0o600); err != nil {
		t.Fatalf("write oversized.pem: %v", err)
	}

	badPolicy := filepath.Join(dir, "bad-policy.yaml")
	if err := os.WriteFile(badPolicy, []byte("unknown_field: true\n"), 0o600); err != nil {
		t.Fatalf("write bad-policy.yaml: %v", err)
	}

	validCA := generateTestRootPEM(t)
	validCAFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(validCAFile, validCA, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	cases := []struct {
		name string
		args []string
	}{
		{name: "unknown_flag", args: []string{"--unknown-flag"}},
		{name: "invalid_format", args: []string{"--format", "xml", "127.0.0.1:443"}},
		{name: "concurrency_zero", args: []string{"--concurrency", "0", "127.0.0.1:443"}},
		{name: "per_host_delay_negative", args: []string{"--per-host-delay", "-1ms", "127.0.0.1:443"}},
		{name: "timeout_zero", args: []string{"--timeout", "0s", "127.0.0.1:443"}},
		{name: "target_timeout_zero", args: []string{"--target-timeout", "0s", "127.0.0.1:443"}},
		{name: "max_probes_zero", args: []string{"--max-probes-per-host", "0", "127.0.0.1:443"}},
		{name: "no_targets", args: []string{}},
		{name: "cidr_target", args: []string{"192.0.2.0/24"}},
		{name: "unknown_policy", args: []string{"--policy", "nonexistent", "127.0.0.1:443"}},
		{name: "bad_policy_file", args: []string{"--policy-file", badPolicy, "127.0.0.1:443"}},
		{name: "missing_ca_bundle", args: []string{"--ca-bundle", filepath.Join(dir, "missing.pem"), "127.0.0.1:443"}},
		{name: "bad_ca_bundle_pem", args: []string{"--ca-bundle", badPEM, "127.0.0.1:443"}},
		{name: "non_cert_ca_bundle_pem", args: []string{"--ca-bundle", nonCertPEM, "127.0.0.1:443"}},
		{name: "oversized_ca_bundle", args: []string{"--ca-bundle", oversizedPEM, "127.0.0.1:443"}},
		{name: "valid_ca_but_bad_target", args: []string{"--ca-bundle", validCAFile, "*.example.com"}},
		{name: "invalid_portscanner", args: []string{"--portscanner", "nmap", "--domain", "example.com"}},
		{name: "negative_portscan_rate", args: []string{"--portscan-rate", "-1", "--domain", "example.com"}},
		{name: "invalid_ports", args: []string{"--ports", "99999", "--domain", "example.com"}},
		{name: "empty_domain_list", args: []string{"--domain", " , "}},
		{name: "empty_dns_servers_list", args: []string{"--dns-servers", " , ", "127.0.0.1:443"}},
		{name: "invalid_dns_server_port", args: []string{"--dns-servers", "1.1.1.1:notaport", "127.0.0.1:443"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tc.args, &stdout, &stderr)
			if code != 3 {
				t.Fatalf("args=%v exit code = %d, want 3; stdout=%q stderr=%q", tc.args, code, stdout.String(), stderr.String())
			}
			if stderr.Len() == 0 {
				t.Fatalf("expected error message on stderr for args=%v", tc.args)
			}
		})
	}
}

func generateTestRootPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen root key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create root cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

type testPKI struct {
	rootPEM  []byte
	leafCert tls.Certificate
}

func generateTestPKI(t *testing.T, dnsName string, notBefore, notAfter time.Time) testPKI {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root cert: %v", err)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}

	return testPKI{
		rootPEM: rootPEM,
		leafCert: tls.Certificate{
			Certificate: [][]byte{leafDER, rootDER},
			PrivateKey:  leafKey,
		},
	}
}

func startLoopbackTCP(t *testing.T, handler func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				handler(conn)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	return ln.Addr().(*net.TCPAddr).Port
}

func startLoopbackTLS(t *testing.T, cfg *tls.Config) int {
	t.Helper()
	return startLoopbackTCP(t, func(c net.Conn) {
		sc := tls.Server(c, cfg)
		_ = sc.Handshake()
	})
}

func TestE2ELiveHybridTLS13PassAndOutputs(t *testing.T) {
	now := time.Now().UTC()
	pki := generateTestPKI(t, "pqc.example.test", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	port := startLoopbackTLS(t, &tls.Config{
		Certificates:     []tls.Certificate{pki.leafCert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	})

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pki.rootPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	jsonOut := filepath.Join(dir, "report.json")
	mdOut := filepath.Join(dir, "report.md")

	origVer := version
	version = "e2e-test"
	t.Cleanup(func() { version = origVer })

	target := fmt.Sprintf("tls://127.0.0.1:%d?sni=pqc.example.test", port)
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--ca-bundle", caFile,
		"--per-host-delay", "0s",
		"--format", "table",
		"--json-out", jsonOut,
		"--md-out", mdOut,
		target,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	if !strings.Contains(stdout.String(), "PQC Perimeter Assessment Report") {
		t.Fatalf("stdout missing table header: %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "pqc.example.test") || !strings.Contains(stdout.String(), "LOW (") || !strings.Contains(stdout.String(), "Risk Summary") {
		t.Fatalf("stdout missing risk summary table fields: %q", stdout.String())
	}

	jsonBytes, err := os.ReadFile(jsonOut)
	if err != nil {
		t.Fatalf("read jsonOut: %v", err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(jsonBytes, &rawMap); err != nil {
		t.Fatalf("unmarshal raw json: %v", err)
	}
	if rawMap["schema_version"] != "1.1" {
		t.Fatalf("schema_version = %v, want 1.1", rawMap["schema_version"])
	}
	summaryMap, ok := rawMap["summary"].(map[string]any)
	if !ok {
		t.Fatalf("missing summary object in JSON")
	}
	for _, dim := range []string{"overall", "kex_hndl", "auth_lifetime", "classical_hygiene"} {
		counts, ok := summaryMap[dim].(map[string]any)
		if !ok {
			t.Fatalf("missing summary.%s map", dim)
		}
		for _, k := range []string{"pass", "warn", "fail", "unknown"} {
			if _, exists := counts[k]; !exists {
				t.Fatalf("summary.%s missing zero-initialized key %q", dim, k)
			}
		}
	}
	riskMap, ok := summaryMap["risk"].(map[string]any)
	if !ok {
		t.Fatalf("missing summary.risk map")
	}
	for _, k := range []string{"critical", "high", "medium", "low", "unknown"} {
		if _, exists := riskMap[k]; !exists {
			t.Fatalf("summary.risk missing zero-initialized key %q", k)
		}
	}

	var rep model.ScanReport
	if err := json.Unmarshal(jsonBytes, &rep); err != nil {
		t.Fatalf("unmarshal ScanReport: %v", err)
	}
	if rep.Metadata.ToolVersion != "e2e-test" || rep.Metadata.PolicyName != "nist" {
		t.Fatalf("unexpected metadata: %+v", rep.Metadata)
	}
	if rep.Summary.Total != 1 || rep.Summary.Overall[model.GradePass] != 1 || rep.Summary.Risk[model.RiskLow] != 1 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	if len(rep.Endpoints) != 1 || rep.Endpoints[0].Grade.Overall != model.GradePass || rep.Endpoints[0].Grade.Risk.Level != model.RiskLow {
		t.Fatalf("unexpected endpoints: %+v", rep.Endpoints)
	}
	if rep.Endpoints[0].TLS == nil || rep.Endpoints[0].TLS.NegotiatedGroup != "X25519MLKEM768" {
		t.Fatalf("expected X25519MLKEM768 negotiated, got %+v", rep.Endpoints[0].TLS)
	}

	mdBytes, err := os.ReadFile(mdOut)
	if err != nil {
		t.Fatalf("read mdOut: %v", err)
	}
	if !strings.Contains(string(mdBytes), "# PQC Perimeter Assessment Report") || !strings.Contains(string(mdBytes), "pqc.example.test") {
		t.Fatalf("unexpected markdown content:\n%s", string(mdBytes))
	}

	// Verify --format json and --format markdown on stdout.
	for _, f := range []string{"json", "markdown"} {
		var outBuf, errBuf bytes.Buffer
		c := run(context.Background(), []string{
			"--ca-bundle", caFile,
			"--per-host-delay", "0s",
			"--format", f,
			target,
		}, &outBuf, &errBuf)
		if c != 0 {
			t.Fatalf("--format %s exit code = %d, want 0; stderr=%s", f, c, errBuf.String())
		}
		if f == "json" {
			var r2 model.ScanReport
			if err := json.Unmarshal(outBuf.Bytes(), &r2); err != nil {
				t.Fatalf("stdout json unmarshal: %v", err)
			}
		} else if !strings.Contains(outBuf.String(), "# PQC Perimeter Assessment Report") {
			t.Fatalf("stdout markdown missing header: %q", outBuf.String())
		}
	}
}

func TestUnwritableOutputFilesExit3(t *testing.T) {
	now := time.Now().UTC()
	pki := generateTestPKI(t, "pqc.example.test", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	port := startLoopbackTLS(t, &tls.Config{
		Certificates: []tls.Certificate{pki.leafCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	target := fmt.Sprintf("tls://127.0.0.1:%d?sni=pqc.example.test", port)
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")

	for _, flagName := range []string{"--json-out", "--md-out", "--html-out", "--pdf-out"} {
		t.Run(flagName, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), []string{
				"--per-host-delay", "0s",
				flagName, filepath.Join(missingDir, "out.file"),
				target,
			}, &stdout, &stderr)
			if code != 3 {
				t.Fatalf("%s exit code = %d, want 3; stderr=%s", flagName, code, stderr.String())
			}
			if flagName == "--pdf-out" && !strings.Contains(stderr.String(), "error writing PDF report") {
				t.Fatalf("--pdf-out stderr lacks the write error: %s", stderr.String())
			}
		})
	}
}

func TestPDFOutWritesPDFAlongsideOtherOutputs(t *testing.T) {
	now := time.Now().UTC()
	pki := generateTestPKI(t, "pqc.example.test", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	port := startLoopbackTLS(t, &tls.Config{
		Certificates: []tls.Certificate{pki.leafCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	dir := t.TempDir()
	pdfPath, mdPath := filepath.Join(dir, "r.pdf"), filepath.Join(dir, "r.md")
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--per-host-delay", "0s", "--pdf-out", pdfPath, "--md-out", mdPath,
		fmt.Sprintf("tls://127.0.0.1:%d?sni=pqc.example.test", port),
	}, &stdout, &stderr)
	if code == 3 || code == 2 {
		t.Fatalf("exit code = %d; stderr=%s", code, stderr.String())
	}
	b, err := os.ReadFile(pdfPath)
	if err != nil {
		t.Fatalf("pdf not written: %v", err)
	}
	if !bytes.HasPrefix(b, []byte("%PDF-")) {
		t.Fatalf("pdf output does not start with %%PDF-: %q", b[:min(8, len(b))])
	}
	if _, err := os.Stat(mdPath); err != nil {
		t.Fatalf("markdown output missing next to the pdf: %v", err)
	}
}

func TestFromJSONRendersXLSXAndCBOMOffline(t *testing.T) {
	dir := t.TempDir()
	srcJSON := filepath.Join(dir, "scan.json")
	rep := model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Metadata:      model.ScanMetadata{ToolVersion: "test", PolicyName: "nist", PolicyBase: "nist", ScannedAt: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)},
		Endpoints: []model.EndpointResult{
			{
				Target:        model.Target{Host: "198.51.100.1", Port: 443, Protocol: model.ProtocolTLS, SNI: "offline.example.test"},
				ResolvedIP:    "198.51.100.1",
				EndpointClass: model.ClassGraded,
				TLS:           &model.TLSResult{NegotiatedVersion: "TLS 1.3", NegotiatedGroup: "X25519MLKEM768", AcceptedVersions: []string{"TLS 1.3"}},
				Grade: model.GradeVerdict{
					Overall: model.GradePass,
					KEXHNDL: model.DimensionGrade{Status: model.GradePass},
					Risk:    model.RiskAssessment{Score: 5, Level: model.RiskLow, Summary: "Supports X25519MLKEM768."},
				},
			},
		},
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcJSON, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	xlsxPath := filepath.Join(dir, "out.xlsx")
	cbomPath := filepath.Join(dir, "out.cbom.json")
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--from-json", srcJSON,
		"--xlsx-out", xlsxPath,
		"--cbom-out", cbomPath,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("--from-json exit = %d, want 0; stderr=%s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("expected silent stdout when --from-json writes file outputs without --format, got %d bytes", stdout.Len())
	}
	xb, err := os.ReadFile(xlsxPath)
	if err != nil || !bytes.HasPrefix(xb, []byte("PK\x03\x04")) {
		t.Fatalf("xlsx output invalid: err=%v prefix=%q", err, xb[:min(4, len(xb))])
	}
	cb, err := os.ReadFile(cbomPath)
	if err != nil || !bytes.Contains(cb, []byte(`"specVersion": "1.6"`)) {
		t.Fatalf("cbom output invalid: err=%v", err)
	}

	// Combining --from-json with targets must fail with exit 3.
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"--from-json", srcJSON, "tls://example.com:443"}, &stdout, &stderr)
	if code != 3 {
		t.Fatalf("--from-json with target exit = %d, want 3", code)
	}
}

func TestE2EPolicyFailuresAndFailOnWarn(t *testing.T) {
	now := time.Now().UTC()
	validPKI := generateTestPKI(t, "pqc.example.test", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	expiredPKI := generateTestPKI(t, "expired.example.test", now.Add(-48*time.Hour), now.Add(-24*time.Hour))

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, validPKI.rootPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	t.Run("classical_tls12_only_fails_exit_1", func(t *testing.T) {
		port := startLoopbackTLS(t, &tls.Config{
			Certificates: []tls.Certificate{validPKI.leafCert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		})
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{
			"--ca-bundle", caFile,
			"--per-host-delay", "0s",
			"--format", "json",
			fmt.Sprintf("tls://127.0.0.1:%d?sni=pqc.example.test", port),
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1; stderr=%s", code, stderr.String())
		}
		var rep model.ScanReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("json unmarshal: %v", err)
		}
		if rep.Endpoints[0].Grade.KEXHNDL.Status != model.GradeFail {
			t.Fatalf("KEXHNDL = %q, want fail", rep.Endpoints[0].Grade.KEXHNDL.Status)
		}
	})

	t.Run("expired_cert_fails_exit_1", func(t *testing.T) {
		port := startLoopbackTLS(t, &tls.Config{
			Certificates:     []tls.Certificate{expiredPKI.leafCert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{
			"--per-host-delay", "0s",
			"--format", "json",
			fmt.Sprintf("tls://127.0.0.1:%d?sni=expired.example.test", port),
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1; stderr=%s", code, stderr.String())
		}
		var rep model.ScanReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("json unmarshal: %v", err)
		}
		if rep.Endpoints[0].Grade.AuthLifetime.Status != model.GradeFail {
			t.Fatalf("AuthLifetime = %q, want fail", rep.Endpoints[0].Grade.AuthLifetime.Status)
		}
	})

	t.Run("cnsa2_and_custom_policy_override_exit_1", func(t *testing.T) {
		port := startLoopbackTLS(t, &tls.Config{
			Certificates:     []tls.Certificate{validPKI.leafCert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		target := fmt.Sprintf("tls://127.0.0.1:%d?sni=pqc.example.test", port)

		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{
			"--ca-bundle", caFile,
			"--per-host-delay", "0s",
			"--policy", "cnsa2",
			target,
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("cnsa2 exit code = %d, want 1; stderr=%s", code, stderr.String())
		}

		customPolicy := filepath.Join(dir, "custom.yaml")
		if err := os.WriteFile(customPolicy, []byte("name: custom-strict\nkex:\n  approved_tls_groups:\n    - MLKEM1024\n"), 0o600); err != nil {
			t.Fatalf("write custom.yaml: %v", err)
		}
		stdout.Reset()
		stderr.Reset()
		code = run(context.Background(), []string{
			"--ca-bundle", caFile,
			"--per-host-delay", "0s",
			"--policy-file", customPolicy,
			"--format", "json",
			target,
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("custom policy exit code = %d, want 1; stderr=%s", code, stderr.String())
		}
		var rep model.ScanReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("json unmarshal: %v", err)
		}
		if rep.Metadata.PolicyName != "custom-strict" || rep.Metadata.PolicyBase != "nist" {
			t.Fatalf("unexpected policy metadata: %+v", rep.Metadata)
		}
	})

	t.Run("fail_on_warn_promotes_warn_to_exit_1", func(t *testing.T) {
		// Omit --ca-bundle so leaf cert is untrusted -> AuthLifetime=warn, Overall=warn.
		port := startLoopbackTLS(t, &tls.Config{
			Certificates:     []tls.Certificate{validPKI.leafCert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		target := fmt.Sprintf("tls://127.0.0.1:%d?sni=pqc.example.test", port)

		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{
			"--per-host-delay", "0s",
			target,
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("without --fail-on-warn exit code = %d, want 0; stderr=%s", code, stderr.String())
		}

		stdout.Reset()
		stderr.Reset()
		code = run(context.Background(), []string{
			"--per-host-delay", "0s",
			"--fail-on-warn",
			target,
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("with --fail-on-warn exit code = %d, want 1; stderr=%s", code, stderr.String())
		}
	})
}

func TestE2EErrorPrecedenceAndCancellation(t *testing.T) {
	now := time.Now().UTC()
	pki := generateTestPKI(t, "pqc.example.test", now.Add(-time.Hour), now.Add(365*24*time.Hour))

	t.Run("unreachable_endpoint_does_not_mask_policy_fail_exit_1", func(t *testing.T) {
		// 1) Policy-failing TLS 1.2 endpoint
		failPort := startLoopbackTLS(t, &tls.Config{
			Certificates: []tls.Certificate{pki.leafCert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		})
		// 2) Closed port (unreachable)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		closedPort := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()

		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{
			"--per-host-delay", "0s",
			"--format", "json",
			fmt.Sprintf("tls://127.0.0.1:%d?sni=pqc.example.test", failPort),
			fmt.Sprintf("tls://127.0.0.1:%d", closedPort),
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1 (unreachable never exits 2; policy fail wins); stderr=%s", code, stderr.String())
		}
		var rep model.ScanReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("json unmarshal: %v", err)
		}
		if rep.Summary.Total != 2 || rep.Summary.Errored != 0 || rep.Summary.Unreachable != 1 || rep.Summary.Reachable != 1 {
			t.Fatalf("unexpected summary: %+v", rep.Summary)
		}
	})

	t.Run("truncated_probe_budget_is_partial_and_known_failure_exits_1", func(t *testing.T) {
		port := startLoopbackTLS(t, &tls.Config{
			Certificates:     []tls.Certificate{pki.leafCert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{
			"--per-host-delay", "0s",
			"--max-probes-per-host", "1",
			"--format", "json",
			fmt.Sprintf("tls://127.0.0.1:%d?sni=pqc.example.test", port),
		}, &stdout, &stderr)
		// Truncation no longer exits 2: the endpoint is class partial; with the legacy prober
		// the incomplete PQ scan grades unknown, and a known fail/unknown still exits 1
		// (exit 4 applies when the partial endpoint grades pass/warn).
		if code != 1 {
			t.Fatalf("exit code = %d, want 1; stderr=%s", code, stderr.String())
		}
		var rep model.ScanReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("json unmarshal: %v", err)
		}
		if rep.Summary.Truncated != 1 || rep.Summary.Partial != 1 || rep.Endpoints[0].TruncatedReason != string(model.ReasonProbeBudget) {
			t.Fatalf("Summary.Truncated = %d Partial = %d reason = %q", rep.Summary.Truncated, rep.Summary.Partial, rep.Endpoints[0].TruncatedReason)
		}
	})

	t.Run("cancelled_context_exits_2_without_writing_files", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		accepted := make(chan struct{})
		port := startLoopbackTCP(t, func(c net.Conn) {
			select {
			case accepted <- struct{}{}:
			default:
			}
			// Hold connection open until context cancels so probe sees cancellation.
			<-ctx.Done()
		})

		go func() {
			<-accepted
			cancel()
		}()

		dir := t.TempDir()
		jsonOut := filepath.Join(dir, "partial.json")
		mdOut := filepath.Join(dir, "partial.md")
		htmlOut := filepath.Join(dir, "partial.html")
		var stdout, stderr bytes.Buffer
		code := run(ctx, []string{
			"--per-host-delay", "0s",
			"--timeout", "5s",
			"--json-out", jsonOut,
			"--md-out", mdOut,
			"--html-out", htmlOut,
			fmt.Sprintf("tls://127.0.0.1:%d", port),
		}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("exit code = %d, want 2; stderr=%s", code, stderr.String())
		}
		if _, err := os.Stat(jsonOut); !os.IsNotExist(err) {
			t.Fatalf("expected %s not to be written on cancellation, stat err=%v", jsonOut, err)
		}
		if _, err := os.Stat(mdOut); !os.IsNotExist(err) {
			t.Fatalf("expected %s not to be written on cancellation, stat err=%v", mdOut, err)
		}
		if _, err := os.Stat(htmlOut); !os.IsNotExist(err) {
			t.Fatalf("expected %s not to be written on cancellation, stat err=%v", htmlOut, err)
		}
	})
}

func TestE2ESTARTTLSSSHAndNmapXML(t *testing.T) {
	now := time.Now().UTC()
	smtpPKI := generateTestPKI(t, "mail.example.test", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	smtpTLS := &tls.Config{
		Certificates:     []tls.Certificate{smtpPKI.leafCert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}

	var sawCustomEHLO atomic.Bool
	smtpPort := startLoopbackTCP(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		_, _ = io.WriteString(c, "220 mail.example.test ESMTP ready\r\n")
		ehloLine, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if strings.TrimSpace(ehloLine) == "EHLO custom.ehlo.test" {
			sawCustomEHLO.Store(true)
		}
		_, _ = io.WriteString(c, "250-mail.example.test\r\n250 STARTTLS\r\n")
		cmdLine, err := br.ReadString('\n')
		if err != nil || !strings.EqualFold(strings.TrimSpace(cmdLine), "STARTTLS") {
			return
		}
		_, _ = io.WriteString(c, "220 Ready to start TLS\r\n")
		sc := tls.Server(c, smtpTLS)
		_ = sc.Handshake()
	})

	// Mock PQC SSH server with mlkem768x25519-sha256 + ssh-ed25519 host key.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen ed25519 key: %v", err)
	}
	edBlob := sshAppendString(nil, []byte("ssh-ed25519"))
	edBlob = sshAppendString(edBlob, pub)

	sshPort := startLoopbackTCP(t, func(c net.Conn) {
		_, _ = io.WriteString(c, "SSH-2.0-MockPQC_1.0\r\n")
		br := bufio.NewReader(c)
		if _, err := br.ReadString('\n'); err != nil {
			return
		}
		srvKex := sshBuildKexInit(
			[]string{"mlkem768x25519-sha256"},
			[]string{"ssh-ed25519"},
			[]string{"aes256-gcm@openssh.com"},
			[]string{"aes256-gcm@openssh.com"},
			[]string{"hmac-sha2-256-etm@openssh.com"},
			[]string{"hmac-sha2-256-etm@openssh.com"},
			[]string{"none"},
			[]string{"none"},
		)
		if err := sshWritePacket(c, srvKex); err != nil {
			return
		}
		// Phase 1 closes right after reading KEXINIT; Phase 2 sends client KEXINIT + msg 30.
		if _, err := sshReadPacket(br); err != nil {
			return
		}
		initPkt, err := sshReadPacket(br)
		if err != nil || len(initPkt) == 0 || initPkt[0] != 30 {
			return
		}
		var reply []byte
		reply = append(reply, 31)
		reply = sshAppendString(reply, edBlob)
		reply = sshAppendString(reply, []byte("server-ephemeral"))
		reply = sshAppendString(reply, []byte("signature"))
		_ = sshWritePacket(c, reply)
	})

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, smtpPKI.rootPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	nmapFile := filepath.Join(dir, "scan.xml")
	nmapXML := fmt.Sprintf(`<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="mail.example.test" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="%d"><state state="open"/><service name="smtp"/></port>
      <port protocol="tcp" portid="%d"><state state="open"/><service name="ssh"/></port>
      <port protocol="tcp" portid="9999"><state state="open"/><service name="unknown-svc"/></port>
    </ports>
  </host>
</nmaprun>
`, smtpPort, sshPort)
	if err := os.WriteFile(nmapFile, []byte(nmapXML), 0o600); err != nil {
		t.Fatalf("write scan.xml: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--nmap-xml", nmapFile,
		"--ca-bundle", caFile,
		"--ehlo-host", "custom.ehlo.test",
		"--per-host-delay", "0s",
		"--format", "json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	if !sawCustomEHLO.Load() {
		t.Fatalf("SMTP server did not receive EHLO custom.ehlo.test")
	}

	var rep model.ScanReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if rep.Metadata.SkippedNmapPorts != 1 {
		t.Fatalf("SkippedNmapPorts = %d, want 1", rep.Metadata.SkippedNmapPorts)
	}
	if rep.Summary.Total != 2 || rep.Summary.Overall[model.GradePass] != 2 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	if rep.Endpoints[0].TLS == nil || !rep.Endpoints[0].TLS.StartTLSUsed || rep.Endpoints[0].TLS.StartTLSSupported == nil || !*rep.Endpoints[0].TLS.StartTLSSupported {
		t.Fatalf("expected SMTP STARTTLS success, got %+v", rep.Endpoints[0].TLS)
	}
	if rep.Endpoints[1].SSH == nil || len(rep.Endpoints[1].SSH.HostKeys) != 1 || rep.Endpoints[1].SSH.HostKeys[0].KeyType != "Ed25519" {
		t.Fatalf("expected SSH Ed25519 host key, got %+v", rep.Endpoints[1].SSH)
	}

	// Also verify --targets file ingestion.
	targetsFile := filepath.Join(dir, "targets.txt")
	targetsContent := fmt.Sprintf("# comment line\n127.0.0.1:%d smtp mail.example.test\n", smtpPort)
	if err := os.WriteFile(targetsFile, []byte(targetsContent), 0o600); err != nil {
		t.Fatalf("write targets.txt: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{
		"--targets", targetsFile,
		"--ca-bundle", caFile,
		"--per-host-delay", "0s",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("--targets exit code = %d, want 0; stderr=%s", code, stderr.String())
	}
}

func sshAppendString(dst, s []byte) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, s...)
}

func sshWritePacket(w io.Writer, payload []byte) error {
	padLen := 8 - ((5 + len(payload)) % 8)
	if padLen < 4 {
		padLen += 8
	}
	if 5+len(payload)+padLen < 16 {
		padLen += 8
	}
	pktLen := uint32(1 + len(payload) + padLen)
	buf := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(buf[0:4], pktLen)
	buf[4] = byte(padLen)
	copy(buf[5:], payload)
	_, err := w.Write(buf)
	return err
}

func sshReadPacket(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	pktLen := binary.BigEndian.Uint32(hdr[:])
	body := make([]byte, pktLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	padLen := int(body[0])
	return body[1 : int(pktLen)-padLen], nil
}

func sshBuildKexInit(kex, hostKeys, c2s, s2c, macC2S, macS2C, compC2S, compS2C []string) []byte {
	var buf []byte
	buf = append(buf, 20)
	var cookie [16]byte
	_, _ = rand.Read(cookie[:])
	buf = append(buf, cookie[:]...)
	for _, nl := range [][]string{
		kex, hostKeys, c2s, s2c, macC2S, macS2C, compC2S, compS2C, nil, nil,
	} {
		buf = sshAppendString(buf, []byte(strings.Join(nl, ",")))
	}
	buf = append(buf, 0, 0, 0, 0, 0)
	return buf
}

func TestE2EIKEv2AndNATTPQCGateways(t *testing.T) {
	// Start a minimal loopback UDP IKEv2 responder supporting AES-256-GCM-16 + SHA2-384 + ECP_256 + ADDKE1=ML-KEM-768.
	startUDPResponder := func(natT bool) int {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket udp: %v", err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 8192)
			for {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				pkt := buf[:n]
				if natT {
					if len(pkt) < 32 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0 {
						continue
					}
					pkt = pkt[4:]
				}
				if len(pkt) < 28 {
					continue
				}
				// Ignore IKEv1 requests.
				if pkt[17] != 0x20 {
					continue
				}
				// Inspect if client offered AES-256-GCM-16 (encr=20, key=256) and optionally ADDKE1=ML-KEM-768 (36).
				hasGCM256 := bytes.Contains(pkt[28:], []byte{1, 0, 0, 20, 0x80, 0x0e, 0x01, 0x00})
				hasECP256 := bytes.Contains(pkt[28:], []byte{4, 0, 0, 19})
				hasADDKE := bytes.Contains(pkt[28:], []byte{6, 0})
				hasMLKEM768 := bytes.Contains(pkt[28:], []byte{6, 0, 0, 36})

				var body []byte
				var firstPayload byte
				if hasGCM256 && hasECP256 && (!hasADDKE || hasMLKEM768) {
					// Build minimal SA + INTERMEDIATE_EXCHANGE_SUPPORTED reply.
					var tr []byte
					// Transform 1: ENCR AES-256-GCM-16 (len=12)
					tr = append(tr, 3, 0, 0, 12, 1, 0, 0, 20, 0x80, 0x0e, 0x01, 0x00)
					// Transform 2: PRF SHA2-384 (len=8)
					tr = append(tr, 3, 0, 0, 8, 2, 0, 0, 6)
					if hasMLKEM768 {
						// Transform 3: KE ECP_256 (more) + Transform 4: ADDKE1 ML-KEM-768 (last)
						tr = append(tr, 3, 0, 0, 8, 4, 0, 0, 19)
						tr = append(tr, 0, 0, 0, 8, 6, 0, 0, 36)
					} else {
						// Transform 3: KE ECP_256 (last)
						tr = append(tr, 0, 0, 0, 8, 4, 0, 0, 19)
					}
					nTr := byte(3)
					if hasMLKEM768 {
						nTr = 4
					}
					propLen := 8 + len(tr)
					prop := make([]byte, propLen)
					binary.BigEndian.PutUint16(prop[2:4], uint16(propLen))
					prop[4] = 1
					prop[5] = 1
					prop[7] = nTr
					copy(prop[8:], tr)

					// SA payload (next=41 Notify)
					saHdr := []byte{41, 0, byte((4 + len(prop)) >> 8), byte(4 + len(prop))}
					// Notify payload: INTERMEDIATE_EXCHANGE_SUPPORTED (16438 = 0x4036), next=0
					ntf := []byte{0, 0, 0, 8, 0, 0, 0x40, 0x36}
					firstPayload = 33
					body = append(body, saHdr...)
					body = append(body, prop...)
					body = append(body, ntf...)
				} else {
					// Notify NO_PROPOSAL_CHOSEN (14)
					firstPayload = 41
					body = []byte{0, 0, 0, 8, 0, 0, 0, 14}
				}

				resp := make([]byte, 28+len(body))
				copy(resp[0:8], pkt[0:8])
				copy(resp[8:16], []byte{1, 2, 3, 4, 5, 6, 7, 8})
				resp[16] = firstPayload
				resp[17] = 0x20
				resp[18] = 34
				resp[19] = 0x20
				binary.BigEndian.PutUint32(resp[24:28], uint32(len(resp)))
				copy(resp[28:], body)

				if natT {
					resp = append([]byte{0, 0, 0, 0}, resp...)
				}
				_, _ = pc.WriteTo(resp, addr)
			}
		}()
		t.Cleanup(func() {
			_ = pc.Close()
			<-done
		})
		return pc.LocalAddr().(*net.UDPAddr).Port
	}

	ikePort := startUDPResponder(false)
	nattPort := startUDPResponder(true)

	dir := t.TempDir()
	jsonOut := filepath.Join(dir, "ike.json")

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--per-host-delay", "0s",
		"--timeout", "150ms",
		fmt.Sprintf("ike://127.0.0.1:%d", ikePort),
		fmt.Sprintf("ike-natt://127.0.0.1:%d", nattPort),
		"--format", "table",
		"--json-out", jsonOut,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("IKE E2E exit code = %d, want 0; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "LOW (5/100)") || !strings.Contains(stdout.String(), "ML-KEM-768") {
		t.Fatalf("unexpected table output:\n%s", stdout.String())
	}

	raw, err := os.ReadFile(jsonOut)
	if err != nil {
		t.Fatalf("read ike.json: %v", err)
	}
	var rep model.ScanReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("unmarshal ike.json: %v", err)
	}
	if rep.Summary.Total != 2 || rep.Summary.Overall[model.GradePass] != 2 || rep.Summary.Risk[model.RiskLow] != 2 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	if rep.Endpoints[0].IKE == nil || rep.Endpoints[0].IKE.NATTraversal || !rep.Endpoints[0].IKE.IKEv2Supported {
		t.Fatalf("unexpected IKE endpoint 0: %+v", rep.Endpoints[0].IKE)
	}
	if rep.Endpoints[1].IKE == nil || !rep.Endpoints[1].IKE.NATTraversal || !rep.Endpoints[1].IKE.IKEv2Supported {
		t.Fatalf("unexpected IKE-NATT endpoint 1: %+v", rep.Endpoints[1].IKE)
	}
}

func TestBuildReport_CAIssuerAndCloudProviderAggregation(t *testing.T) {
	pol, err := policy.Load("nist", "")
	if err != nil {
		t.Fatalf("policy.Load: %v", err)
	}
	endpoints := []model.EndpointResult{
		{
			Target:        model.Target{Host: "a.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "a.example.com", Source: "cli"},
			CloudProvider: "Cloudflare",
			Server:        "cloudflare",
			TLS: &model.TLSResult{
				CertChain: []model.CertInfo{{Issuer: "CN=R11,O=Let's Encrypt,C=US"}},
			},
		},
		{
			Target:        model.Target{Host: "b.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "b.example.com", Source: "cli"},
			CloudProvider: "Cloudflare",
			Server:        "nginx/1.24.0",
			TLS: &model.TLSResult{
				CAIssuer:  "DigiCert",
				CertChain: []model.CertInfo{{Issuer: "CN=R11,O=Let's Encrypt,C=US"}},
			},
		},
		{
			Target:        model.Target{Host: "c.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "c.example.com", Source: "cli"},
			CloudProvider: "AWS (CloudFront)",
			TLS: &model.TLSResult{
				CertChain: []model.CertInfo{{Issuer: "CN=Internal,O=Acme PKI", SelfSigned: true}},
			},
		},
		{
			Target: model.Target{Host: "d.example.com", Port: 22, Protocol: model.ProtocolSSH, Source: "cli"},
			SSH:    &model.SSHResult{Banner: "SSH-2.0-OpenSSH_9.6"},
		},
	}

	rep := buildReport(time.Now().UTC(), 0, len(endpoints), pol, endpoints)
	if rep.Endpoints[0].TLS.CAIssuer != "Let's Encrypt" {
		t.Errorf("endpoints[0].TLS.CAIssuer = %q, want Let's Encrypt", rep.Endpoints[0].TLS.CAIssuer)
	}
	if rep.Endpoints[1].TLS.CAIssuer != "DigiCert" {
		t.Errorf("endpoints[1].TLS.CAIssuer = %q, want DigiCert (preserved)", rep.Endpoints[1].TLS.CAIssuer)
	}
	if rep.Endpoints[2].TLS.CAIssuer != "Self-Signed" {
		t.Errorf("endpoints[2].TLS.CAIssuer = %q, want Self-Signed", rep.Endpoints[2].TLS.CAIssuer)
	}

	wantCAs := map[string]int{
		"Let's Encrypt": 1,
		"DigiCert":      1,
		"Self-Signed":   1,
	}
	if !reflect.DeepEqual(rep.Summary.CAIssuers, wantCAs) {
		t.Errorf("Summary.CAIssuers = %v, want %v", rep.Summary.CAIssuers, wantCAs)
	}
	wantProvs := map[string]int{
		"Cloudflare (CDN/WAF)": 2,
		"AWS (CloudFront)":     1,
	}
	if !reflect.DeepEqual(rep.Summary.CloudProviders, wantProvs) {
		t.Errorf("Summary.CloudProviders = %v, want %v", rep.Summary.CloudProviders, wantProvs)
	}
	wantServers := map[string]int{
		"cloudflare":          1,
		"nginx/1.24.0":        1,
		"SSH-2.0-OpenSSH_9.6": 1,
	}
	if !reflect.DeepEqual(rep.Summary.Servers, wantServers) {
		t.Errorf("Summary.Servers = %v, want %v", rep.Summary.Servers, wantServers)
	}
}

func TestBuildReportPopulatesRemediation(t *testing.T) {
	pol, err := policy.Load("nist", "")
	if err != nil {
		t.Fatalf("policy.Load: %v", err)
	}
	now := time.Now().UTC()
	endpoints := []model.EndpointResult{
		{
			Target:        model.Target{Host: "cf.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "cf.example.com", Source: "cli"},
			CloudProvider: "Cloudflare (CDN/WAF)",
			TLS: &model.TLSResult{
				PQCGroupScanComplete: true,
				CipherScanComplete:   true,
				CertChain:            []model.CertInfo{{Issuer: "CN=R11,O=Let's Encrypt,C=US", NotAfter: now.Add(90 * 24 * time.Hour)}},
			},
		},
		{
			Target: model.Target{Host: "acme.zendesk.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "acme.zendesk.com", Source: "cli"},
			TLS: &model.TLSResult{
				PQCGroupScanComplete: true,
				CipherScanComplete:   true,
				CertChain:            []model.CertInfo{{Issuer: "CN=DigiCert,O=DigiCert Inc,C=US", NotAfter: now.Add(90 * 24 * time.Hour)}},
			},
		},
		{
			Target: model.Target{Host: "ssh.example.com", Port: 22, Protocol: model.ProtocolSSH, Source: "cli"},
			SSH:    &model.SSHResult{Banner: "SSH-2.0-OpenSSH_9.6", KEXAlgorithms: []string{"curve25519-sha256"}},
		},
	}

	rep := buildReport(now, 0, len(endpoints), pol, endpoints)
	for i, ep := range rep.Endpoints {
		if ep.Remediation == nil {
			t.Fatalf("endpoints[%d].Remediation is nil", i)
		}
		if ep.Remediation.Platform == "" || ep.Remediation.Ownership == "" || ep.Remediation.Priority == "" || len(ep.Remediation.Steps) == 0 {
			t.Errorf("endpoints[%d].Remediation incomplete: %+v", i, ep.Remediation)
		}
	}
	if rep.Endpoints[0].Remediation.Platform != "Cloudflare (CDN/WAF)" || rep.Endpoints[0].Remediation.Ownership != "cloud-managed" {
		t.Errorf("ep[0] remediation = %+v", rep.Endpoints[0].Remediation)
	}
	if !strings.Contains(rep.Endpoints[0].Remediation.CANote, "Let's Encrypt") {
		t.Errorf("ep[0] CANote = %q, want Let's Encrypt", rep.Endpoints[0].Remediation.CANote)
	}
	if rep.Endpoints[1].Remediation.Ownership != "vendor-managed" || rep.Endpoints[1].Remediation.VendorContact == "" {
		t.Errorf("ep[1] remediation = %+v", rep.Endpoints[1].Remediation)
	}
	if rep.Endpoints[2].Remediation.Platform != "OpenSSH" || rep.Endpoints[2].Remediation.Ownership != "self-managed" {
		t.Errorf("ep[2] remediation = %+v", rep.Endpoints[2].Remediation)
	}
}

func TestE2EDomainDiscoveryMergeAndCloudDetection(t *testing.T) {
	now := time.Now().UTC()
	pki := generateTestPKI(t, "edge.cloudfront.net", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	port := startLoopbackTLS(t, &tls.Config{
		Certificates:     []tls.Certificate{pki.leafCert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pki.rootPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	origDiscover := discoverFunc
	t.Cleanup(func() { discoverFunc = origDiscover })

	var gotOpts discover.Options
	discoverFunc = func(_ context.Context, opts discover.Options) ([]model.Target, discover.Stats, error) {
		gotOpts = opts
		return []model.Target{
			{Host: "127.0.0.1", Port: port, Protocol: model.ProtocolTLS, SNI: "edge.cloudfront.net", Source: "discover"},
			{Host: "127.0.0.1", Port: port, Protocol: model.ProtocolTLS, SNI: "edge.cloudfront.net", Source: "discover"},
		}, discover.Stats{SubdomainsFound: 1, LiveHosts: 1, UniquePublicIPs: 1, OpenEndpoints: 2}, nil
	}

	// 1. Run with --domain alone (plus duplicate positional target) -> deduplicated to 1 endpoint, cloud detected.
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--domain", "cloudfront.net",
		"--ports", fmt.Sprintf("%d,8443", port),
		"--portscanner", "builtin",
		"--portscan-rate", "300",
		"--include-quic",
		"--ca-bundle", caFile,
		"--per-host-delay", "0s",
		"--format", "json",
		fmt.Sprintf("tls://127.0.0.1:%d?sni=edge.cloudfront.net", port),
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("domain discovery exit code = %d, want 0; stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}

	if !reflect.DeepEqual(gotOpts.Domains, []string{"cloudfront.net"}) {
		t.Errorf("discover Domains = %v, want [cloudfront.net]", gotOpts.Domains)
	}
	wantPorts, _ := portscan.ParsePorts(fmt.Sprintf("%d,8443", port))
	if !reflect.DeepEqual(gotOpts.Ports, wantPorts) {
		t.Errorf("discover Ports = %v, want %v", gotOpts.Ports, wantPorts)
	}
	if !gotOpts.IncludeQUIC || gotOpts.PortScanner != "builtin" || gotOpts.PortScanRate != 300 {
		t.Errorf("unexpected discover options: %+v", gotOpts)
	}

	var rep model.ScanReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("json unmarshal: %v", err)
	}
	if rep.Summary.Total != 1 || rep.Metadata.TargetsTotal != 1 {
		t.Fatalf("expected deduplicated total=1, got summary=%+v metadata=%+v", rep.Summary, rep.Metadata)
	}
	if rep.Endpoints[0].CloudProvider != "AWS (CloudFront)" {
		t.Errorf("CloudProvider = %q, want AWS (CloudFront)", rep.Endpoints[0].CloudProvider)
	}
	if rep.Endpoints[0].TLS == nil || rep.Endpoints[0].TLS.CAIssuer != "Test Root CA" {
		t.Errorf("TLS.CAIssuer = %+v, want Test Root CA", rep.Endpoints[0].TLS)
	}
	if rep.Summary.CloudProviders["AWS (CloudFront)"] != 1 {
		t.Errorf("Summary.CloudProviders = %v, want AWS (CloudFront): 1", rep.Summary.CloudProviders)
	}
	if rep.Summary.CAIssuers["Test Root CA"] != 1 {
		t.Errorf("Summary.CAIssuers = %v, want Test Root CA: 1", rep.Summary.CAIssuers)
	}

	// 2. --no-cloud-detect disables cloud attribution, and --domain alone works with 0 positional args.
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{
		"--domain", "cloudfront.net",
		"--no-cloud-detect",
		"--ca-bundle", caFile,
		"--per-host-delay", "0s",
		"--format", "json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("--no-cloud-detect exit code = %d, want 0; stderr=%s", code, stderr.String())
	}
	var repNoCloud model.ScanReport
	if err := json.Unmarshal(stdout.Bytes(), &repNoCloud); err != nil {
		t.Fatalf("json unmarshal no-cloud: %v", err)
	}
	if repNoCloud.Endpoints[0].CloudProvider != "" || len(repNoCloud.Summary.CloudProviders) != 0 {
		t.Errorf("expected no cloud provider with --no-cloud-detect, got ep=%q summary=%v",
			repNoCloud.Endpoints[0].CloudProvider, repNoCloud.Summary.CloudProviders)
	}

	// 3. Discovery finding zero open endpoints exits 0 with empty report.
	discoverFunc = func(_ context.Context, _ discover.Options) ([]model.Target, discover.Stats, error) {
		return nil, discover.Stats{SubdomainsFound: 1}, nil
	}
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"--domain", "empty.example.com", "--format", "json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("empty discovery exit code = %d, want 0; stderr=%s", code, stderr.String())
	}
	var emptyRep model.ScanReport
	if err := json.Unmarshal(stdout.Bytes(), &emptyRep); err != nil {
		t.Fatalf("json unmarshal empty: %v", err)
	}
	if emptyRep.Summary.Total != 0 {
		t.Errorf("empty discovery Total = %d, want 0", emptyRep.Summary.Total)
	}
}

func TestE2EHTMLOutputAndFormatHTML(t *testing.T) {
	now := time.Now().UTC()
	pki := generateTestPKI(t, "html.example.test", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	port := startLoopbackTLS(t, &tls.Config{
		Certificates:     []tls.Certificate{pki.leafCert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pki.rootPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	htmlOut := filepath.Join(dir, "report.html")
	target := fmt.Sprintf("tls://127.0.0.1:%d?sni=html.example.test", port)

	// 1. --html-out file write alongside table stdout
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--ca-bundle", caFile,
		"--per-host-delay", "0s",
		"--format", "table",
		"--html-out", htmlOut,
		target,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("--html-out exit code = %d, want 0; stderr=%s", code, stderr.String())
	}
	htmlBytes, err := os.ReadFile(htmlOut)
	if err != nil {
		t.Fatalf("read htmlOut: %v", err)
	}
	htmlStr := string(htmlBytes)
	for _, want := range []string{"<!DOCTYPE html>", "PQC Perimeter Assessment Report", "html.example.test", "X25519MLKEM768"} {
		if !strings.Contains(htmlStr, want) {
			t.Fatalf("--html-out content missing %q", want)
		}
	}

	// 2. --format html on stdout
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{
		"--ca-bundle", caFile,
		"--per-host-delay", "0s",
		"--format", "html",
		target,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("--format html exit code = %d, want 0; stderr=%s", code, stderr.String())
	}
	stdoutHTML := stdout.String()
	for _, want := range []string{"<!DOCTYPE html>", "PQC Perimeter Assessment Report", "html.example.test", "X25519MLKEM768"} {
		if !strings.Contains(stdoutHTML, want) {
			t.Fatalf("--format html stdout missing %q", want)
		}
	}
}

func TestE2EMultiTargetProgressAndDNSServers(t *testing.T) {
	now := time.Now().UTC()
	pki := generateTestPKI(t, "a.example.test", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	port := startLoopbackTLS(t, &tls.Config{
		Certificates:     []tls.Certificate{pki.leafCert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pki.rootPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	// Local mock UDP DNS server answering CNAME for a.example.test.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	dnsDone := make(chan struct{})
	go func() {
		defer close(dnsDone)
		buf := make([]byte, 512)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if n < 17 {
				continue
			}
			off := 12
			var labels []string
			for off < n {
				ln := int(buf[off])
				off++
				if ln == 0 || off+ln > n {
					break
				}
				labels = append(labels, string(buf[off:off+ln]))
				off += ln
			}
			if off+4 > n {
				continue
			}
			qtype := binary.BigEndian.Uint16(buf[off : off+2])
			qEnd := off + 4
			qname := strings.ToLower(strings.Join(labels, "."))

			resp := make([]byte, 0, 128)
			resp = append(resp, buf[0], buf[1])
			if qtype == 5 && qname == "a.example.test" {
				var rdata []byte
				for _, lbl := range []string{"uuid-1", "cfargotunnel", "com"} {
					rdata = append(rdata, byte(len(lbl)))
					rdata = append(rdata, lbl...)
				}
				rdata = append(rdata, 0)
				resp = append(resp, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:qEnd]...)
				resp = append(resp, 0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c)
				resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
				resp = append(resp, rdata...)
			} else {
				resp = append(resp, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:qEnd]...)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		<-dnsDone
	})

	origCNAME := cloudDetectCNAME
	cloudDetectCNAME = true
	t.Cleanup(func() { cloudDetectCNAME = origCNAME })

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--ca-bundle", caFile,
		"--per-host-delay", "0s",
		"--dns-servers", pc.LocalAddr().String(),
		"--format", "json",
		fmt.Sprintf("tls://127.0.0.1:%d?sni=a.example.test", port),
		fmt.Sprintf("tls://127.0.0.1:%d?sni=b.example.test", port),
	}, &stdout, &stderr)
	if code != 0 && code != 1 {
		t.Fatalf("unexpected exit code = %d; stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}

	errOut := stderr.String()
	if !strings.Contains(errOut, "[scan] completed 2/2 endpoints in ") {
		t.Errorf("stderr missing scan completion progress:\n%s", errOut)
	}
	if !strings.Contains(errOut, "[enrich] resolving CNAME for 2 hostname(s)...") {
		t.Errorf("stderr missing enrich CNAME progress:\n%s", errOut)
	}

	var rep model.ScanReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("json unmarshal: %v", err)
	}
	if len(rep.Endpoints) != 2 {
		t.Fatalf("len(Endpoints) = %d, want 2", len(rep.Endpoints))
	}
	if rep.Endpoints[0].CloudProvider != "Cloudflare (Zero Trust Tunnel)" {
		t.Errorf("Endpoints[0].CloudProvider = %q, want Cloudflare (Zero Trust Tunnel)", rep.Endpoints[0].CloudProvider)
	}
}

func TestRun_DomainPassesDNSOptionsToDiscovery(t *testing.T) {
	origDiscover := discoverFunc
	t.Cleanup(func() { discoverFunc = origDiscover })
	var got discover.Options
	discoverFunc = func(_ context.Context, opts discover.Options) ([]model.Target, discover.Stats, error) {
		got = opts
		return nil, discover.Stats{}, nil
	}
	var stdout, stderr bytes.Buffer
	run(context.Background(), []string{
		"--domain", "example.com", "--no-cloud-detect",
		"--dns-servers", "10.0.0.53:53, 9.9.9.9",
		"--dns-concurrency", "10",
	}, &stdout, &stderr)
	if want := []string{"10.0.0.53:53", "9.9.9.9"}; !reflect.DeepEqual(got.DNSServers, want) {
		t.Errorf("DNSServers = %v, want %v", got.DNSServers, want)
	}
	if got.DNSConcurrency != 10 {
		t.Errorf("DNSConcurrency = %d, want 10", got.DNSConcurrency)
	}

	// Defaults: nothing set -> no servers, concurrency 0 (resolver picks 200).
	got = discover.Options{}
	run(context.Background(), []string{"--domain", "example.com", "--no-cloud-detect"}, &stdout, &stderr)
	if len(got.DNSServers) != 0 || got.DNSConcurrency != 0 {
		t.Errorf("defaults = %v/%d, want none/0", got.DNSServers, got.DNSConcurrency)
	}
}

func TestE2EHTMLOutDirectoryWritesMultiPageSite(t *testing.T) {
	now := time.Now().UTC()
	pki := generateTestPKI(t, "site.example.test", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	port := startLoopbackTLS(t, &tls.Config{
		Certificates: []tls.Certificate{pki.leafCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pki.rootPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(dir, "site")
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--ca-bundle", caFile, "--per-host-delay", "0s", "--format", "table", "--html-out", site,
		fmt.Sprintf("tls://127.0.0.1:%d?sni=site.example.test", port),
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d; stderr=%s", code, stderr.String())
	}
	for _, n := range []string{"index.html", "endpoints-001.html", "services-001.html", "diagnostics-001.html", "remediation.html", "style.css"} {
		if _, err := os.Stat(filepath.Join(site, n)); err != nil {
			t.Errorf("site lacks %s: %v", n, err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(site, "services-001.html"))
	if !strings.Contains(string(b), "site.example.test:") {
		t.Errorf("services page does not list the scanned service")
	}
}
