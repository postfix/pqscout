package report

import (
	"encoding/json"
	"os"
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
