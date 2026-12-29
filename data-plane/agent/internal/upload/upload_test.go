package upload

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"datashield/agent/internal/client"
	"datashield/agent/internal/discovery"
	"datashield/agent/internal/secrets"
	"datashield/agent/internal/upload/contracttest"
)

func fp(i int) string { return fmt.Sprintf("%064x", i) }

func sampleInput() Input {
	start := time.Date(2026, 12, 29, 10, 0, 0, 0, time.FixedZone("CET", 3600))
	return Input{
		StartedAt:  start,
		FinishedAt: start.Add(90 * time.Second),
		Report: discovery.Report{
			Tools: []discovery.Tool{
				{ID: "claude-desktop", Name: "Claude Desktop", ConfigPath: "/Users/e/Library/Application Support/Claude/claude_desktop_config.json",
					Servers: []discovery.Server{
						{Name: "filesystem", Command: "npx", Reaches: []discovery.Reach{{Path: "/Users/e/projects", Write: true, How: "mcp-filesystem-args"}}},
						{Name: "fetch", Command: "uvx", Egress: true}, // nil Reaches must still encode as []
					}},
				{ID: "cursor", Name: "Cursor", ConfigPath: "/Users/e/.cursor/mcp.json"}, // nil Servers
			},
			Warnings: []string{"must not be sent"},
		},
		Findings: []secrets.Finding{
			{Path: "/Users/e/projects/a/.env", Line: 3, RuleID: "generic-secret-assignment", Fingerprint: fp(1), Severity: "medium"},
			{Path: "/Users/e/projects/a/key.pem", Line: 1, RuleID: "private-key", Fingerprint: fp(2), Severity: "high"},
			{Path: "/Users/e/elsewhere/x", Line: 9, RuleID: "slack-token", Fingerprint: fp(3), Severity: "low"},
		},
	}
}

func TestBuildMatchesContract(t *testing.T) {
	p, err := Build(sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := contracttest.Validate(p.Body)
	if err != nil {
		t.Fatalf("batch breaks the contract: %v\n%s", err, p.Body)
	}
	if !parsed.Complete || parsed.Tools != 2 || parsed.Findings != 3 {
		t.Fatalf("unexpected batch %+v", parsed)
	}
	var raw map[string]any
	_ = json.Unmarshal(p.Body, &raw)
	if raw["scan_started_at"] != "2026-12-29T09:00:00.000Z" || raw["scan_finished_at"] != "2026-12-29T09:01:30.000Z" {
		t.Fatalf("times: %v %v", raw["scan_started_at"], raw["scan_finished_at"])
	}
	if strings.Contains(string(p.Body), "warnings") || strings.Contains(string(p.Body), "null") {
		t.Fatalf("body has warnings or nulls: %s", p.Body)
	}
	// Most severe first.
	if p.Batch.Findings[0].Severity != "high" || p.Batch.Findings[2].Severity != "low" {
		t.Fatalf("findings not ordered by severity: %+v", p.Batch.Findings)
	}
	s := p.Summary
	if s.Tools != 2 || s.Servers != 2 || s.Folders != 1 || s.Findings != 3 ||
		s.BySeverity != (Severities{High: 1, Medium: 1, Low: 1}) || s.Dropped != 0 || s.Truncated != 0 {
		t.Fatalf("summary %+v", s)
	}
	if s.ByTool[0].Findings != 2 || s.ByTool[1].Findings != 0 {
		t.Fatalf("per-tool findings %+v", s.ByTool)
	}
	if !uuidLike(p.Batch.BatchID) {
		t.Fatalf("batch id %q", p.Batch.BatchID)
	}
}

func uuidLike(s string) bool {
	_, err := contracttest.Validate([]byte(`{"schema_version":1,"batch_id":"` + s + `","scan_started_at":"2026-01-01T00:00:00Z","scan_finished_at":"2026-01-01T00:00:00Z","tools":[],"findings":[],"complete":true}`))
	return err == nil
}

func TestBuildCleansAndDropsWhatTheServerWouldReject(t *testing.T) {
	in := sampleInput()
	in.Report.Tools[0].Name = "Claude\nDesktop"
	in.Report.Tools[0].Servers[0].Name = strings.Repeat("n", 150)
	in.Report.Tools[0].Servers[0].Reaches = append(in.Report.Tools[0].Servers[0].Reaches,
		discovery.Reach{Path: "relative/dir", How: "mcp-path-arg"},
		discovery.Reach{Path: "/ok", How: "Not A Slug"})
	in.Report.Tools = append(in.Report.Tools, discovery.Tool{ID: "BAD ID", Name: "x", ConfigPath: "/x"})
	in.Findings = append(in.Findings,
		secrets.Finding{Path: "/a", Line: 1, RuleID: "x", Fingerprint: "SECRET-LOOKING", Severity: "high"},
		secrets.Finding{Path: "/a", Line: 0, RuleID: "x", Fingerprint: fp(9), Severity: "high"},
		secrets.Finding{Path: "/a", Line: 1, RuleID: "x", Fingerprint: fp(9), Severity: "critical"},
		secrets.Finding{Path: "/tab\tname", Line: 1, RuleID: "x", Fingerprint: fp(8), Severity: "low"})
	p, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := contracttest.Validate(p.Body); err != nil {
		t.Fatalf("cleaned batch still breaks the contract: %v", err)
	}
	if p.Summary.Dropped != 6 || !p.Batch.Complete {
		t.Fatalf("dropped %d complete %v", p.Summary.Dropped, p.Batch.Complete)
	}
	if len([]rune(p.Batch.Tools[0].Servers[0].Name)) != MaxServerNameChars {
		t.Fatal("long server name not cut")
	}
	if strings.Contains(string(p.Body), "SECRET-LOOKING") {
		t.Fatal("an invalid fingerprint was sent")
	}
}

func TestBuildCapsFindingsAndMarksIncomplete(t *testing.T) {
	in := sampleInput()
	in.Findings = nil
	for i := 0; i < MaxFindings+10; i++ {
		sev := "low"
		if i%1000 == 0 {
			sev = "high"
		}
		in.Findings = append(in.Findings, secrets.Finding{Path: fmt.Sprintf("/f/%06d", i), Line: 1, RuleID: "r", Fingerprint: fp(i), Severity: sev})
	}
	p, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Batch.Findings) != MaxFindings || p.Summary.Truncated != 10 || p.Batch.Complete {
		t.Fatalf("findings %d truncated %d complete %v", len(p.Batch.Findings), p.Summary.Truncated, p.Batch.Complete)
	}
	if p.Summary.BySeverity.High != 6 {
		t.Fatalf("high findings must be kept first, got %d", p.Summary.BySeverity.High)
	}
	if _, err := contracttest.Validate(p.Body); err != nil {
		t.Fatal(err)
	}
}

func TestBuildStaysUnderTwoMiB(t *testing.T) {
	in := sampleInput()
	in.Findings = nil
	long := "/" + strings.Repeat("d", 3000)
	for i := 0; i < 2000; i++ { // about 6 MB of paths
		in.Findings = append(in.Findings, secrets.Finding{Path: fmt.Sprintf("%s/%d", long, i), Line: 1, RuleID: "r", Fingerprint: fp(i), Severity: "high"})
	}
	p, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Body) > MaxBodyBytes || p.Batch.Complete || p.Summary.Truncated == 0 {
		t.Fatalf("body %d bytes, complete %v, truncated %d", len(p.Body), p.Batch.Complete, p.Summary.Truncated)
	}
	if len(p.Batch.Findings) < 500 {
		t.Fatalf("kept only %d findings", len(p.Batch.Findings))
	}
}

func TestBuildCapsTools(t *testing.T) {
	in := sampleInput()
	in.Findings = nil
	in.Report.Tools = nil
	for i := 0; i < MaxTools+1; i++ {
		in.Report.Tools = append(in.Report.Tools, discovery.Tool{ID: fmt.Sprintf("t%d", i), Name: "T", ConfigPath: "/c"})
	}
	p, err := Build(in)
	if err != nil || len(p.Batch.Tools) != MaxTools || p.Batch.Complete {
		t.Fatalf("tools %d complete %v err %v", len(p.Batch.Tools), p.Batch.Complete, err)
	}
}

// --- sending ---

func newUploader(t *testing.T, statuses ...int) (*Uploader, *contracttest.Server, *[]time.Duration) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(nil)
	s := &contracttest.Server{Pub: pub, FailNext: statuses}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	waits := &[]time.Duration{}
	u := &Uploader{
		Client: client.New(srv.URL), Key: key, CredentialID: "cred-1", DeviceID: "dev-1",
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Sleep: func(_ context.Context, d time.Duration) error { *waits = append(*waits, d); return nil },
	}
	return u, s, waits
}

func prepared(t *testing.T) Prepared {
	p, err := Build(sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSendAccepted(t *testing.T) {
	u, s, _ := newUploader(t)
	p := prepared(t)
	res, err := u.Send(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if res.Response.Status != "accepted" || res.Response.BatchID != p.Batch.BatchID || res.Response.Counts.Findings != 3 || res.Attempts != 1 {
		t.Fatalf("result %+v", res)
	}
	// Resending the same batch is a no-op on the server.
	res, err = u.Send(context.Background(), p)
	if err != nil || res.Response.Status != "duplicate" {
		t.Fatalf("resend: %+v %v", res, err)
	}
	if _, _, _, accepted := s.Snapshot(); accepted != 1 {
		t.Fatalf("server stored %d batches", accepted)
	}
}

func TestRetryResendsSameBatchWithFreshTokens(t *testing.T) {
	u, s, waits := newUploader(t, 503, 502, 429)
	p := prepared(t)
	res, err := u.Send(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if res.Attempts != 4 || res.Response.Status != "accepted" {
		t.Fatalf("result %+v", res)
	}
	jtis, statuses, bodies, _ := s.Snapshot()
	if fmt.Sprint(statuses) != "[503 502 429 200]" {
		t.Fatalf("statuses %v", statuses)
	}
	seen := map[string]bool{}
	for _, j := range jtis {
		if seen[j] {
			t.Fatalf("jti %s reused", j)
		}
		seen[j] = true
	}
	for _, b := range bodies {
		if string(b) != string(p.Body) {
			t.Fatal("a retry sent a different body (batch_id must stay the same)")
		}
	}
	// 30 s, 1 min, then at least 60 s after the 429.
	w := *waits
	if len(w) != 3 || w[0] < 30*time.Second || w[0] > 33*time.Second || w[1] < time.Minute || w[1] > 66*time.Second || w[2] < RateLimitWait {
		t.Fatalf("waits %v", w)
	}
}

func TestTwoUnauthorizedInARowMeansRevoked(t *testing.T) {
	u, s, waits := newUploader(t)
	s.SetRevoked(true)
	_, err := u.Send(context.Background(), prepared(t))
	if !errors.Is(err, client.ErrUnauthorized) {
		t.Fatalf("want ErrUnauthorized, got %v", err)
	}
	if _, statuses, _, _ := s.Snapshot(); len(statuses) != 2 || len(*waits) != 1 || (*waits)[0] != DefaultRetry.First {
		t.Fatalf("statuses %v waits %v", statuses, *waits)
	}
}

func TestOneUnauthorizedThenSuccess(t *testing.T) {
	u, _, _ := newUploader(t, 401)
	res, err := u.Send(context.Background(), prepared(t))
	if err != nil || res.Attempts != 2 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestPermanentErrorsAreNotRetried(t *testing.T) {
	for _, code := range []int{413, 422} {
		u, s, waits := newUploader(t, code)
		_, err := u.Send(context.Background(), prepared(t))
		var rej *client.RejectedError
		if code == 413 && !errors.Is(err, client.ErrTooLarge) || code == 422 && !errors.As(err, &rej) {
			t.Fatalf("HTTP %d: got %v", code, err)
		}
		if _, statuses, _, _ := s.Snapshot(); len(statuses) != 1 || len(*waits) != 0 {
			t.Fatalf("HTTP %d retried: %v", code, statuses)
		}
	}
}

func TestGivesUpAfterAttempts(t *testing.T) {
	u, s, _ := newUploader(t, 503, 503, 503, 503)
	u.Retry = Retry{Attempts: 3, First: time.Second, Max: time.Second}
	_, err := u.Send(context.Background(), prepared(t))
	var se *client.StatusError
	if !errors.As(err, &se) || se.Code != 503 {
		t.Fatalf("got %v", err)
	}
	if _, statuses, _, _ := s.Snapshot(); len(statuses) != 3 {
		t.Fatalf("attempts %v", statuses)
	}
}

func TestStopsWhenContextEnds(t *testing.T) {
	u, _, _ := newUploader(t, 503)
	ctx, cancel := context.WithCancel(context.Background())
	u.Sleep = func(context.Context, time.Duration) error { cancel(); return context.Canceled }
	if _, err := u.Send(ctx, prepared(t)); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}
