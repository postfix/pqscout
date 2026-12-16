package quicprobe

import (
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

func TestQUICRetriesFieldSetOnRecoveredProbe(t *testing.T) {
	fastRetry(t, 2*time.Second)
	out, _ := probeQUIC(t, mockQUICServerCfg{silent: true, silentFirstN: 1}, 100*time.Millisecond)
	if len(out.Probes) == 0 || out.Probes[0].Status != model.StatusOK || out.Probes[0].Retries != 1 {
		t.Fatalf("want first probe ok with Retries=1, got %+v", out.Probes)
	}
}
