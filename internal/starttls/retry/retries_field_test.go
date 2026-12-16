package retry

import (
	"strings"
	"testing"

	"github.com/postfix/pqscout/internal/model"
)

func TestOutcomeRecordSetsRetriesField(t *testing.T) {
	r := Outcome{Status: model.StatusOK, Retries: 2}.Record(model.StageBanner)
	if r.Retries != 2 || !strings.Contains(r.Evidence, "retries=2") {
		t.Fatalf("record = %+v, want Retries=2 and evidence kept", r)
	}
	if r := (Outcome{Status: model.StatusOK}).Record(model.StageBanner); r.Retries != 0 {
		t.Fatalf("no retries must stay 0: %+v", r)
	}
}
