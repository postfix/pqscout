package report

import (
	"bytes"
	"strings"
	"testing"
)

// ENDPOINT = DNS name, SERVICE = name+port+protocol. The risk donut, the Diagnostics
// header/placeholder and the KPI subtext count services and must say so; probe
// targets are not a user-facing unit.
func TestWriteHTML_TerminologyNamesTheUnit(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, sampleHTMLReport()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`"Graded services"`,
		`"Services by class: "`,
		`Filter by name, IP, reason or evidence...`,
		` services: KEX / HNDL pass`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{`"Endpoint" : "Endpoints"`, `"Endpoints by class: "`, `Filter endpoints by name, IP`, "probe target", "Probe target"} {
		if strings.Contains(out, bad) {
			t.Errorf("leftover %q", bad)
		}
	}
}
