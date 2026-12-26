package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWUAOutcomeAcceptsSingleOrMultipleKBs(t *testing.T) {
	for _, raw := range []string{
		`{"status":"installed","kbs":"KB2267602"}`,
		`{"status":"installed","kbs":["KB2267602"]}`,
		`{"status":"installed","kbs":["KB5122876","KB5122882"]}`,
		`{"status":"installed","kbs":[]}`,
		`{"status":"installed","kbs":null}`,
	} {
		var out wuaOutcome
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatalf("unmarshal %s: %v", raw, err)
		}
		if len(out.KBs) == 0 && strings.Contains(raw, "KB2267602") {
			t.Fatalf("single KB lost from %s", raw)
		}
	}
	if !strings.Contains(psWUAScript, `$out.kbs=@($sel.KBs)`) {
		t.Fatal("WUA script no longer normalizes the KB list to an array")
	}
}
