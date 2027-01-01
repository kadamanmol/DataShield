package contracttest

import (
	"strings"
	"testing"
)

const good = `{"schema_version":1,"batch_id":"0b0e3c9a-1111-4222-8333-444455556666",
"scan_started_at":"2026-12-29T10:00:00Z","scan_finished_at":"2026-12-29T11:01:30+01:00",
"tools":[{"id":"claude-desktop","name":"Claude Desktop","config_path":"/c.json",
 "servers":[{"name":"filesystem","command":"npx","egress":false,"reaches":[{"path":"/p","write":true,"how":"mcp-filesystem-args"}]}]}],
"findings":[{"path":"/p/.env","line":3,"rule_id":"generic-secret-assignment","fingerprint":"` + "0000000000000000000000000000000000000000000000000000000000000001" + `","severity":"high"}],
"complete":true}`

// The contract's own example passes, and each kind of breakage is caught.
func TestValidateIsStrict(t *testing.T) {
	if _, err := Validate([]byte(good)); err != nil {
		t.Fatalf("contract example rejected: %v", err)
	}
	bad := map[string]string{
		"unknown top field": strings.Replace(good, `"complete":true`, `"complete":true,"extra":1`, 1),
		"unknown nested":    strings.Replace(good, `"command":"npx"`, `"command":"npx","env":{}`, 1),
		"missing complete":  strings.Replace(good, ",\n\"complete\":true", "", 1),
		"string for bool":   strings.Replace(good, `"egress":false`, `"egress":"no"`, 1),
		"string for int":    strings.Replace(good, `"line":3`, `"line":"3"`, 1),
		"no offset":         strings.Replace(good, `10:00:00Z`, `10:00:00`, 1),
		"relative path":     strings.Replace(good, `"/p/.env"`, `"p/.env"`, 1),
		"short fingerprint": strings.Replace(good, `0000000000000000000000000000000000000000000000000000000000000001`, `01`, 1),
		"null tools":        strings.Replace(good, `"tools":[`, `"tools":null,"x":[`, 1),
		"bad severity":      strings.Replace(good, `"severity":"high"`, `"severity":"critical"`, 1),
		"finished first":    strings.Replace(good, `11:01:30+01:00`, `09:01:30+00:00`, 1),
		"ai note in v1":     strings.Replace(good, `"severity":"high"`, `"severity":"high","ai_note":"ai-label"`, 1),
		"ai checks in v1":   strings.Replace(good, `"complete":true`, `"complete":true,"ai_checks":"on"`, 1),
		"version 3":         strings.Replace(good, `"schema_version":1`, `"schema_version":3`, 1),
	}
	for name, body := range bad {
		if _, err := Validate([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSchemaVersion2(t *testing.T) {
	v2 := strings.Replace(good, `"schema_version":1`, `"schema_version":2`, 1)
	ok := []string{
		v2,
		strings.Replace(v2, `"severity":"high"`, `"severity":"low","ai_note":"likely-example"`, 1),
		strings.Replace(v2, `"complete":true`, `"complete":true,"ai_checks":"off-apple-intelligence"`, 1),
	}
	for _, b := range ok {
		if _, err := Validate([]byte(b)); err != nil {
			t.Errorf("rejected: %v", err)
		}
	}
	bad := []string{
		strings.Replace(v2, `"severity":"high"`, `"severity":"high","ai_note":"secret is hunter2"`, 1),
		strings.Replace(v2, `"complete":true`, `"complete":true,"ai_checks":"maybe"`, 1),
	}
	for _, b := range bad {
		if _, err := Validate([]byte(b)); err == nil {
			t.Errorf("accepted: %s", b)
		}
	}
}
