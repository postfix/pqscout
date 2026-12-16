package tlsprobe

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// Every record whose evidence reports "retries=N" carries Retries=N, and a probe
// that recovered after a reset has Retries=1 on its ok record.
func TestProbeRetriesFieldMatchesEvidence(t *testing.T) {
	var seen atomic.Int32
	_, dial := wireHost(t, classicalTLS13(func(ch parsedWireClientHello) action {
		if seen.Add(1) == 1 {
			return resetNow()
		}
		return reply(serverHello13(ch.NamedGroups[0]))
	}))
	out := probeWith(t, dial, newFakeClock(), 60*time.Second)
	withRetries := 0
	for _, p := range out.Probes {
		var n int
		if _, err := fmt.Sscanf(p.Evidence, "retries=%d", &n); err == nil {
			withRetries++
			if p.Retries != n {
				t.Errorf("record %+v: Retries=%d, evidence says %d", p, p.Retries, n)
			}
		} else if p.Retries != 0 {
			t.Errorf("record %+v: Retries set without evidence", p)
		}
	}
	if withRetries == 0 {
		t.Fatal("expected at least one record with retries evidence")
	}
	ok := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusOK && p.PQ && p.Group != "" })
	if len(ok) == 0 || ok[0].Retries != 1 {
		t.Fatalf("first PQ ok record must have Retries=1: %+v", ok)
	}
}

// All-PQ-reset path: pq_intolerant and exhausted records also carry the count.
func TestProbeRetriesFieldOnPQIntolerant(t *testing.T) {
	_, dial := wireHost(t, classicalTLS13(func(parsedWireClientHello) action { return resetNow() }))
	out := probeWith(t, dial, newFakeClock(), 60*time.Second)
	for _, p := range out.Probes {
		var n int
		if _, err := fmt.Sscanf(p.Evidence, "retries=%d", &n); err == nil && p.Retries != n {
			t.Errorf("record %+v: Retries=%d, evidence says %d", p, p.Retries, n)
		}
	}
	in := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusPQIntolerant })
	if len(in) == 0 || in[0].Retries == 0 {
		t.Fatalf("first pq_intolerant record must carry Retries>0: %+v", in)
	}
}
