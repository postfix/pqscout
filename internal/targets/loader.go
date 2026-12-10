package targets

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/postfix/pqscout/internal/model"
)

const (
	maxTargetsFileBytes = 1 << 20  // 1 MiB
	maxNmapXMLFileBytes = 64 << 20 // 64 MiB
)

var (
	ErrInvalidTarget = errors.New("invalid target")
	ErrNoTargets     = errors.New("no scannable targets")
)

type LoadResult struct {
	Targets          []model.Target
	SkippedNmapPorts int
}

type schemeInfo struct {
	protocol    model.Protocol
	defaultPort int
}

var supportedSchemes = map[string]schemeInfo{
	"tls":      {protocol: model.ProtocolTLS, defaultPort: 443},
	"https":    {protocol: model.ProtocolTLS, defaultPort: 443},
	"ssh":      {protocol: model.ProtocolSSH, defaultPort: 22},
	"smtp":     {protocol: model.ProtocolSMTP, defaultPort: 25},
	"smtps":    {protocol: model.ProtocolTLS, defaultPort: 465},
	"imap":     {protocol: model.ProtocolIMAP, defaultPort: 143},
	"imaps":    {protocol: model.ProtocolTLS, defaultPort: 993},
	"pop3":     {protocol: model.ProtocolPOP3, defaultPort: 110},
	"pop3s":    {protocol: model.ProtocolTLS, defaultPort: 995},
	"ldap":     {protocol: model.ProtocolLDAP, defaultPort: 389},
	"ldaps":    {protocol: model.ProtocolTLS, defaultPort: 636},
	"ftp":      {protocol: model.ProtocolFTP, defaultPort: 21},
	"ftps":     {protocol: model.ProtocolTLS, defaultPort: 990},
	"ike":      {protocol: model.ProtocolIKE, defaultPort: 500},
	"ikev2":    {protocol: model.ProtocolIKE, defaultPort: 500},
	"ipsec":    {protocol: model.ProtocolIKE, defaultPort: 500},
	"ike-natt": {protocol: model.ProtocolIKENATT, defaultPort: 4500},
	"quic":        {protocol: model.ProtocolQUIC, defaultPort: 443},
	"http3":       {protocol: model.ProtocolQUIC, defaultPort: 443},
	"h3":          {protocol: model.ProtocolQUIC, defaultPort: 443},
	"dtls":        {protocol: model.ProtocolDTLS, defaultPort: 443},
	"openvpn":     {protocol: model.ProtocolOpenVPN, defaultPort: 1194},
	"ovpn":        {protocol: model.ProtocolOpenVPN, defaultPort: 1194},
	"openvpn-udp": {protocol: model.ProtocolOpenVPN, defaultPort: 1194},
	"openvpn-tcp": {protocol: model.ProtocolOpenVPNTCP, defaultPort: 1194},
	"ovpn-tcp":    {protocol: model.ProtocolOpenVPNTCP, defaultPort: 1194},
}

type targetKey struct {
	host     string
	port     int
	protocol model.Protocol
	sni      string
}

// Load ingests, validates, normalizes, and deduplicates scan targets from CLI arguments,
// a target file, and/or an nmap XML file.
func Load(args []string, targetsFile string, nmapXMLFile string) (LoadResult, error) {
	var res LoadResult
	seen := make(map[targetKey]struct{})

	addTarget := func(t model.Target) {
		key := targetKey{
			host:     t.Host,
			port:     t.Port,
			protocol: t.Protocol,
			sni:      t.SNI,
		}
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		res.Targets = append(res.Targets, t)
	}

	for _, raw := range args {
		t, err := parseURI(raw, "cli")
		if err != nil {
			return LoadResult{}, err
		}
		addTarget(t)
	}

	if targetsFile != "" {
		fileTargets, err := loadTargetsFile(targetsFile)
		if err != nil {
			return LoadResult{}, err
		}
		for _, t := range fileTargets {
			addTarget(t)
		}
	}

	if nmapXMLFile != "" {
		nmapTargets, skipped, err := loadNmapXML(nmapXMLFile)
		if err != nil {
			return LoadResult{}, err
		}
		res.SkippedNmapPorts += skipped
		for _, t := range nmapTargets {
			addTarget(t)
		}
	}

	if len(res.Targets) == 0 {
		return res, ErrNoTargets
	}
	return res, nil
}

func readCappedFile(path string, maxBytes int64, label string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s %q: %v", ErrInvalidTarget, label, path, err)
	}
	defer f.Close()

	if info, statErr := f.Stat(); statErr == nil && info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s %q exceeds %d bytes", ErrInvalidTarget, label, path, maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s %q: %v", ErrInvalidTarget, label, path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s %q exceeds %d bytes", ErrInvalidTarget, label, path, maxBytes)
	}
	return data, nil
}

func loadTargetsFile(path string) ([]model.Target, error) {
	data, err := readCappedFile(path, maxTargetsFileBytes, "targets file")
	if err != nil {
		return nil, err
	}

	var out []model.Target
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), maxTargetsFileBytes)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		t, parseErr := parseTargetFileLine(line)
		if parseErr != nil {
			return nil, fmt.Errorf("targets file line %d: %w", lineNum, parseErr)
		}
		out = append(out, t)
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return nil, fmt.Errorf("%w: scan targets file: %v", ErrInvalidTarget, scanErr)
	}
	return out, nil
}

func parseTargetFileLine(line string) (model.Target, error) {
	fields := strings.Fields(line)
	if len(fields) == 1 {
		return parseURI(fields[0], "file")
	}
	if len(fields) > 3 {
		return model.Target{}, fmt.Errorf("%w: expected at most 3 columns, got %d in %q", ErrInvalidTarget, len(fields), line)
	}

	// Column format: host[:port] protocol [sni]
	if strings.Contains(fields[0], "://") || strings.Contains(fields[0], "?") {
		return model.Target{}, fmt.Errorf("%w: cannot combine URI syntax with columns in %q", ErrInvalidTarget, line)
	}

	host, port, hasPort, err := splitHostPort(fields[0])
	if err != nil {
		return model.Target{}, err
	}

	protoToken := strings.ToLower(fields[1])
	info, ok := supportedSchemes[protoToken]
	if !ok {
		return model.Target{}, fmt.Errorf("%w: unsupported protocol %q", ErrInvalidTarget, fields[1])
	}
	if !hasPort {
		port = info.defaultPort
	}

	var explicitSNI string
	if len(fields) == 3 {
		explicitSNI = fields[2]
	}
	return buildTarget(host, port, info.protocol, explicitSNI, "file")
}

type nmapRun struct {
	XMLName xml.Name   `xml:"nmaprun"`
	Hosts   []nmapHost `xml:"host"`
}

type nmapHost struct {
	Addresses []nmapAddress  `xml:"address"`
	Hostnames []nmapHostname `xml:"hostnames>hostname"`
	Ports     []nmapPort     `xml:"ports>port"`
}

type nmapAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type nmapPort struct {
	Protocol string       `xml:"protocol,attr"`
	PortID   int          `xml:"portid,attr"`
	State    nmapState    `xml:"state"`
	Service  *nmapService `xml:"service"`
}

type nmapState struct {
	State string `xml:"state,attr"`
}

type nmapService struct {
	Name   string `xml:"name,attr"`
	Tunnel string `xml:"tunnel,attr"`
}

func loadNmapXML(path string) ([]model.Target, int, error) {
	data, err := readCappedFile(path, maxNmapXMLFileBytes, "nmap XML file")
	if err != nil {
		return nil, 0, err
	}

	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, 0, fmt.Errorf("%w: parse nmap XML %q: %v", ErrInvalidTarget, path, err)
	}

	var out []model.Target
	skipped := 0

	for _, h := range run.Hosts {
		ipAddr := pickNmapAddress(h.Addresses)
		if ipAddr == "" {
			continue
		}
		sni := pickNmapHostname(h.Hostnames)

		for _, p := range h.Ports {
			isTCP := strings.EqualFold(p.Protocol, "tcp")
			isUDP := strings.EqualFold(p.Protocol, "udp")
			if !isTCP && !isUDP {
				continue
			}
			if !strings.EqualFold(p.State.State, "open") {
				continue
			}
			if p.PortID < 1 || p.PortID > 65535 {
				return nil, 0, fmt.Errorf("%w: invalid port %d in nmap XML", ErrInvalidTarget, p.PortID)
			}

			var (
				proto model.Protocol
				ok    bool
			)
			if isUDP {
				proto, ok = mapNmapUDPPortService(p.PortID, p.Service)
				if !ok {
					continue
				}
			} else {
				proto, ok = mapNmapPortService(p.PortID, p.Service)
				if !ok {
					skipped++
					continue
				}
			}

			t, err := buildTarget(ipAddr, p.PortID, proto, sni, "nmap_xml")
			if err != nil {
				return nil, 0, err
			}
			out = append(out, t)
		}
	}

	return out, skipped, nil
}

func pickNmapAddress(addrs []nmapAddress) string {
	for _, a := range addrs {
		addrType := strings.ToLower(strings.TrimSpace(a.AddrType))
		if addrType != "ipv4" && addrType != "ipv6" {
			continue
		}
		if parsed, err := netip.ParseAddr(strings.TrimSpace(a.Addr)); err == nil {
			return parsed.String()
		}
	}
	return ""
}

func pickNmapHostname(hostnames []nmapHostname) string {
	var ptrCandidate string
	for _, hn := range hostnames {
		norm := normalizeDNSName(hn.Name)
		if !isValidHostname(norm) {
			continue
		}
		if strings.EqualFold(hn.Type, "user") {
			return norm
		}
		if strings.EqualFold(hn.Type, "PTR") && ptrCandidate == "" {
			ptrCandidate = norm
		}
	}
	return ptrCandidate
}

func mapNmapPortService(port int, svc *nmapService) (model.Protocol, bool) {
	if svc != nil && (strings.TrimSpace(svc.Name) != "" || strings.TrimSpace(svc.Tunnel) != "") {
		if strings.EqualFold(strings.TrimSpace(svc.Tunnel), "ssl") {
			return model.ProtocolTLS, true
		}
		switch strings.ToLower(strings.TrimSpace(svc.Name)) {
		case "https", "https-alt", "smtps", "imaps", "pop3s", "ldapssl", "ldaps", "ftps":
			return model.ProtocolTLS, true
		case "smtp", "submission":
			return model.ProtocolSMTP, true
		case "imap":
			return model.ProtocolIMAP, true
		case "pop3":
			return model.ProtocolPOP3, true
		case "ldap":
			return model.ProtocolLDAP, true
		case "ftp":
			return model.ProtocolFTP, true
		case "ssh":
			return model.ProtocolSSH, true
		case "openvpn":
			return model.ProtocolOpenVPNTCP, true
		default:
			return "", false
		}
	}

	// Absent <service>: strictly check well-known port whitelist.
	switch port {
	case 21:
		return model.ProtocolFTP, true
	case 22:
		return model.ProtocolSSH, true
	case 25, 587:
		return model.ProtocolSMTP, true
	case 110:
		return model.ProtocolPOP3, true
	case 143:
		return model.ProtocolIMAP, true
	case 389:
		return model.ProtocolLDAP, true
	case 443, 465, 636, 990, 993, 995, 8443:
		return model.ProtocolTLS, true
	default:
		return "", false
	}
}

func mapNmapUDPPortService(port int, svc *nmapService) (model.Protocol, bool) {
	if svc != nil && strings.TrimSpace(svc.Name) != "" {
		switch strings.ToLower(strings.TrimSpace(svc.Name)) {
		case "isakmp", "ike", "ikev2":
			return model.ProtocolIKE, true
		case "nat-t-ike", "ipsec-nat-t", "ike-natt":
			return model.ProtocolIKENATT, true
		case "quic", "http3", "h3":
			return model.ProtocolQUIC, true
		case "dtls":
			return model.ProtocolDTLS, true
		case "openvpn":
			return model.ProtocolOpenVPN, true
		default:
			return "", false
		}
	}

	switch port {
	case 500:
		return model.ProtocolIKE, true
	case 4500:
		return model.ProtocolIKENATT, true
	case 1194:
		return model.ProtocolOpenVPN, true
	default:
		return "", false
	}
}

func parseURI(raw string, source string) (model.Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, "#\r\n") {
		return model.Target{}, fmt.Errorf("%w: empty or malformed target %q", ErrInvalidTarget, raw)
	}

	var scheme string
	if idx := strings.Index(s, "://"); idx >= 0 {
		scheme = strings.ToLower(s[:idx])
		s = s[idx+3:]
		if scheme == "" {
			return model.Target{}, fmt.Errorf("%w: empty scheme in %q", ErrInvalidTarget, raw)
		}
	}

	var explicitSNI string
	if qIdx := strings.Index(s, "?"); qIdx >= 0 {
		queryStr := s[qIdx+1:]
		s = s[:qIdx]
		vals, err := url.ParseQuery(queryStr)
		if err != nil {
			return model.Target{}, fmt.Errorf("%w: invalid query in %q: %v", ErrInvalidTarget, raw, err)
		}
		for k, v := range vals {
			if k != "sni" || len(v) != 1 || strings.TrimSpace(v[0]) == "" {
				return model.Target{}, fmt.Errorf("%w: invalid query parameter in %q", ErrInvalidTarget, raw)
			}
			explicitSNI = v[0]
		}
		if len(vals) == 0 {
			return model.Target{}, fmt.Errorf("%w: empty query in %q", ErrInvalidTarget, raw)
		}
	}

	host, port, hasPort, err := splitHostPort(s)
	if err != nil {
		return model.Target{}, err
	}

	var proto model.Protocol
	if scheme != "" {
		info, ok := supportedSchemes[scheme]
		if !ok {
			return model.Target{}, fmt.Errorf("%w: unsupported scheme %q", ErrInvalidTarget, scheme)
		}
		proto = info.protocol
		if !hasPort {
			port = info.defaultPort
		}
	} else {
		if !hasPort {
			port = 443
			proto = model.ProtocolTLS
		} else {
			proto = inferProtocolFromPort(port)
		}
	}

	return buildTarget(host, port, proto, explicitSNI, source)
}

func splitHostPort(s string) (host string, port int, hasPort bool, err error) {
	if s == "" || strings.ContainsAny(s, "/\\ \t") {
		return "", 0, false, fmt.Errorf("%w: invalid host/port %q", ErrInvalidTarget, s)
	}
	if _, pErr := netip.ParsePrefix(s); pErr == nil {
		return "", 0, false, fmt.Errorf("%w: CIDR ranges are not supported: %q", ErrInvalidTarget, s)
	}

	// Handle bracketed IPv6 with or without port.
	if strings.HasPrefix(s, "[") {
		if strings.HasSuffix(s, "]") {
			inner := s[1 : len(s)-1]
			addr, aErr := netip.ParseAddr(inner)
			if aErr != nil || !addr.Is6() {
				return "", 0, false, fmt.Errorf("%w: invalid bracketed IPv6 %q", ErrInvalidTarget, s)
			}
			return addr.String(), 0, false, nil
		}
		h, pStr, splitErr := net.SplitHostPort(s)
		if splitErr != nil {
			return "", 0, false, fmt.Errorf("%w: invalid bracketed host:port %q", ErrInvalidTarget, s)
		}
		addr, aErr := netip.ParseAddr(h)
		if aErr != nil || !addr.Is6() {
			return "", 0, false, fmt.Errorf("%w: invalid bracketed IPv6 %q", ErrInvalidTarget, s)
		}
		p, pErr := parsePort(pStr)
		if pErr != nil {
			return "", 0, false, pErr
		}
		return addr.String(), p, true, nil
	}

	// Bare IPv6 literal without brackets or port.
	if addr, aErr := netip.ParseAddr(s); aErr == nil {
		return addr.String(), 0, false, nil
	}

	if strings.Contains(s, ":") {
		h, pStr, splitErr := net.SplitHostPort(s)
		if splitErr != nil {
			return "", 0, false, fmt.Errorf("%w: invalid host:port %q", ErrInvalidTarget, s)
		}
		p, pErr := parsePort(pStr)
		if pErr != nil {
			return "", 0, false, pErr
		}
		return h, p, true, nil
	}

	return s, 0, false, nil
}

func parsePort(pStr string) (int, error) {
	p, err := strconv.Atoi(pStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("%w: invalid port %q", ErrInvalidTarget, pStr)
	}
	return p, nil
}

func inferProtocolFromPort(port int) model.Protocol {
	switch port {
	case 22:
		return model.ProtocolSSH
	case 25, 587:
		return model.ProtocolSMTP
	case 110:
		return model.ProtocolPOP3
	case 143:
		return model.ProtocolIMAP
	case 389:
		return model.ProtocolLDAP
	case 21:
		return model.ProtocolFTP
	case 500:
		return model.ProtocolIKE
	case 4500:
		return model.ProtocolIKENATT
	case 1194:
		return model.ProtocolOpenVPN
	default:
		return model.ProtocolTLS
	}
}

func buildTarget(rawHost string, port int, proto model.Protocol, rawExplicitSNI string, source string) (model.Target, error) {
	if _, err := netip.ParsePrefix(rawHost); err == nil {
		return model.Target{}, fmt.Errorf("%w: CIDR range not allowed: %q", ErrInvalidTarget, rawHost)
	}

	host := normalizeDNSName(rawHost)
	isIP := false
	if addr, err := netip.ParseAddr(host); err == nil {
		isIP = true
		host = addr.String()
	} else if !isValidHostname(host) {
		return model.Target{}, fmt.Errorf("%w: invalid hostname %q", ErrInvalidTarget, rawHost)
	}

	var sni string
	if rawExplicitSNI != "" {
		normSNI := normalizeDNSName(rawExplicitSNI)
		if _, err := netip.ParseAddr(normSNI); err == nil || !isValidHostname(normSNI) {
			return model.Target{}, fmt.Errorf("%w: invalid SNI hostname %q", ErrInvalidTarget, rawExplicitSNI)
		}
		sni = normSNI
	}

	var warnings []string
	if proto == model.ProtocolSSH || proto.IsIKE() {
		sni = ""
	} else if proto.IsTLSFamily() {
		if sni == "" {
			if isIP {
				warnings = []string{"missing_sni_hostname"}
			} else {
				sni = host
			}
		}
	}

	return model.Target{
		Host:         host,
		Port:         port,
		Protocol:     proto,
		SNI:          sni,
		Source:       source,
		InitWarnings: warnings,
	}, nil
}

func normalizeDNSName(s string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(s)), ".")
}

func isValidHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	if strings.ContainsAny(h, "* /\\?#:\t\r\n[]@") {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
			if i == 0 || i == len(label)-1 {
				if !isAlnum {
					return false
				}
			} else if !isAlnum && c != '-' {
				return false
			}
		}
	}
	return true
}
