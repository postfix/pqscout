package report

import (
	"bytes"
	"strings"
	"testing"
)

// ENDPOINT = DNS name, SERVICE = name+port+protocol, PROBE TARGET = one IP per service.
// The risk donut, the Diagnostics header/placeholder and the KPI subtext count probe
// targets and must say so.
func TestWriteHTML_TerminologyNamesTheUnit(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, sampleHTMLReport()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`"Probe target" : "Probe targets"`,
		`"Probe targets by class: "`,
		`Filter probe targets by name, IP, reason or evidence...`,
		`probe targets: KEX / HNDL pass`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{`"Endpoint" : "Endpoints"`, `"Endpoints by class: "`, `Filter endpoints by name, IP`} {
		if strings.Contains(out, bad) {
			t.Errorf("leftover %q", bad)
		}
	}
}
