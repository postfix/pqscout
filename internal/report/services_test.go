package report

import (
	"html"
	"strings"
	"testing"

	"github.com/postfix/pqscout/internal/model"
)

func serviceReport(withDiscovery bool) model.ScanReport {
	mk := func(host, sni string, port int, p model.Protocol, c model.EndpointClass) model.EndpointResult {
		return model.EndpointResult{Target: model.Target{Host: host, SNI: sni, Port: port, Protocol: p}, EndpointClass: c}
	}
	eps := []model.EndpointResult{
		mk("192.0.2.1", "access.example.com", 443, model.ProtocolTLS, model.ClassGraded),
		mk("192.0.2.2", "access.example.com", 443, model.ProtocolTLS, model.ClassUnreachable),
		mk("192.0.2.1", "access.example.com", 443, model.ProtocolQUIC, model.ClassUnconfirmed),
		mk("192.0.2.3", "b.example.com", 22, model.ProtocolSSH, model.ClassErrored),
	}
	rep := model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Metadata:      model.ScanMetadata{PolicyName: "nist", PolicyBase: "nist", ToolVersion: "t"},
		Summary:       model.Summary{Total: 4, Reachable: 2},
		Endpoints:     eps,
	}
	rep.Summary.ApplyServices(eps)
	if withDiscovery {
		rep.Metadata.Discovery = &model.Discovery{DNSNames: 1721, ResolvedNames: 1500, UnresolvedNames: 221,
			UniqueIPs: 423, IPsWithOpenPorts: 400, Endpoints: 9965}
	}
	return rep
}

func TestServiceLinesInAllFormats(t *testing.T) {
	for name, s := range renderAll(t, serviceReport(true)) {
		if name == "html" {
			s = html.UnescapeString(s) // html/template escapes "+"
		}
		if name == "json" {
			for _, k := range []string{`"names": 2`, `"names_reachable": 2`, `"services": 3`, `"services_reachable": 2`,
				`"service_classes"`, `"endpoint_classes"`, `"probe_targets": 4`} {
				if !strings.Contains(s, k) {
					t.Errorf("json missing %s", k)
				}
			}
			continue
		}
		for _, want := range []string{
			"DNS names found=1721 | resolved=1500 | not resolving (not scanned)=221 | endpoints scanned (DNS names with at least one open service)=2 | services (name+port+protocol)=3 | probe targets (one IP per service)=9965 | unique public IPs=423 | IPs with open ports=400",
			"Endpoints (DNS names): 2 | reachable: 2",
			"Services (name+port+protocol): 3 | reachable: 2 | graded=1 errored=1 n/a=0 partial=0 unconfirmed=1 unreachable=0",
			"Probe targets (IP+port+transport per service): Total=4 Reachable=2 |",
		} {
			if !strings.Contains(s, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
	}
}

func TestServiceLinesWithoutDiscovery(t *testing.T) {
	for name, s := range renderAll(t, serviceReport(false)) {
		if name == "html" {
			s = html.UnescapeString(s)
		}
		if name == "json" {
			continue
		}
		if !strings.Contains(s, "Services (name+port+protocol): 3") || strings.Contains(s, "DNS names found") {
			t.Errorf("%s: want service line and no discovery funnel", name)
		}
	}
}

// A hand-built report without service counters gets them derived from its endpoints.
func TestServiceCountersDerivedWhenAbsent(t *testing.T) {
	rep := serviceReport(false)
	rep.Summary = model.Summary{Total: 4, Reachable: 2}
	if s := renderAll(t, rep)["table"]; !strings.Contains(s, "Services (name+port+protocol): 3") {
		t.Errorf("table lacks derived services line:\n%s", s)
	}
}

func TestHTMLKPICardShowsDNSNameCount(t *testing.T) {
	s := html.UnescapeString(renderAll(t, serviceReport(true))["html"])
	for _, want := range []string{`label: "Total Endpoints"`, `String(endpointNames)`, `" services | "`, `" probe targets"`} {
		if !strings.Contains(s, want) {
			t.Errorf("html KPI script missing %s", want)
		}
	}
}
