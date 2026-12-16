package tlsprobe

import (
	"context"
	"testing"

	"github.com/postfix/pqscout/internal/model"
)

// The probe budget no longer surfaces as the retired "rate_limited" error code.
func TestClassifyStage1ErrorBudgetIsNotRateLimited(t *testing.T) {
	e := classifyStage1Error(model.ErrProbeBudgetExceeded, "tls_handshake", context.Background())
	if e.Code == "rate_limited" || e.Code != "probe_budget" {
		t.Fatalf("code = %q, want probe_budget", e.Code)
	}
}
