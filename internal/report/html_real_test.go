package report

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/postfix/pqscout/internal/model"
)

// Manual check on a real scan: PQSCOUT_HTML_SRC=<report.json> PQSCOUT_HTML_OUT=<out.html>.
func TestRenderRealReport(t *testing.T) {
	src, out := os.Getenv("PQSCOUT_HTML_SRC"), os.Getenv("PQSCOUT_HTML_OUT")
	if src == "" || out == "" {
		t.Skip("PQSCOUT_HTML_SRC / PQSCOUT_HTML_OUT not set")
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	var rep model.ScanReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := WriteHTML(f, rep); err != nil {
		t.Fatal(err)
	}
}

// Manual check on a real scan: PQSCOUT_HTML_SRC=<report.json> PQSCOUT_SITE_OUT=<dir>.
func TestRenderRealSite(t *testing.T) {
	src, out := os.Getenv("PQSCOUT_HTML_SRC"), os.Getenv("PQSCOUT_SITE_OUT")
	if src == "" || out == "" {
		t.Skip("PQSCOUT_HTML_SRC / PQSCOUT_SITE_OUT not set")
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	var rep model.ScanReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	if err := WriteHTMLSite(out, rep); err != nil {
		t.Fatal(err)
	}
}

// Manual check on a real scan: PQSCOUT_HTML_SRC=<report.json> PQSCOUT_CF_WANT=<merged Cloudflare count>.
func TestRealReportMergesCloudflareLabels(t *testing.T) {
	src, want := os.Getenv("PQSCOUT_HTML_SRC"), os.Getenv("PQSCOUT_CF_WANT")
	if src == "" || want == "" {
		t.Skip("PQSCOUT_HTML_SRC / PQSCOUT_CF_WANT not set")
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	var rep model.ScanReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	got := normalizeSummary(rep.Summary).CloudProviders
	if _, split := got["Cloudflare"]; split || strconv.Itoa(got["Cloudflare (CDN/WAF)"]) != want {
		t.Fatalf("Cloudflare providers = %v, want only CDN/WAF=%s", got, want)
	}
}
