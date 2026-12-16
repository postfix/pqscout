package model

import (
	"encoding/json"
	"strings"
	"testing"
)

// The retry count is its own JSON key and omitted when zero.
func TestProbeRecordRetriesJSONKey(t *testing.T) {
	b, err := json.Marshal(ProbeRecord{Stage: StageTLSGroups, Status: StatusOK, Retries: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"retries":2`) {
		t.Fatalf("json %s lacks retries:2", b)
	}
	b, _ = json.Marshal(ProbeRecord{Stage: StageTLSGroups, Status: StatusOK})
	if strings.Contains(string(b), "retries") {
		t.Fatalf("zero retries must be omitted: %s", b)
	}
}
