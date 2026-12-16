package report

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/postfix/pqscout/internal/model"
)

// Manual check on a real scan: PQSCOUT_PDF_SRC=<report.json> PQSCOUT_PDF_OUT=<out.pdf>.
func TestRenderRealPDF(t *testing.T) {
	src, out := os.Getenv("PQSCOUT_PDF_SRC"), os.Getenv("PQSCOUT_PDF_OUT")
	if src == "" || out == "" {
		t.Skip("PQSCOUT_PDF_SRC / PQSCOUT_PDF_OUT not set")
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
	if err := WritePDF(f, rep); err != nil {
		t.Fatal(err)
	}
}
