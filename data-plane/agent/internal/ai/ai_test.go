package ai

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// The test binary stands in for the Swift helper when DATASHIELD_FAKE_HELPER is set.
func TestMain(m *testing.M) {
	if mode := os.Getenv("DATASHIELD_FAKE_HELPER"); mode != "" {
		fakeHelper(mode)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func fakeHelper(mode string) {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<20)
	for in.Scan() {
		var req map[string]any
		_ = json.Unmarshal(in.Bytes(), &req)
		id := req["id"]
		var out map[string]any
		switch req["op"] {
		case "status":
			switch mode {
			case "off":
				out = map[string]any{"id": id, "available": false, "reason": "apple-intelligence-off"}
			case "garbage":
				fmt.Println("not json")
				continue
			default:
				out = map[string]any{"id": id, "available": true}
			}
		case "review":
			switch mode {
			case "hang":
				time.Sleep(time.Hour)
			case "wrong-id":
				out = map[string]any{"id": 999, "verdict": "example"}
			case "odd":
				out = map[string]any{"id": id, "verdict": "definitely-real", "reason": "vibes"}
			default:
				v := "real"
				if strings.Contains(req["path"].(string), "example") {
					v = "example"
				}
				out = map[string]any{"id": id, "verdict": v, "reason": "other"}
			}
		case "label":
			if mode == "odd" {
				out = map[string]any{"id": id, "label": "secret-stuff", "confidence": "total"}
			} else {
				out = map[string]any{"id": id, "label": "payroll", "confidence": "high"}
			}
		}
		raw, _ := json.Marshal(out)
		fmt.Println(string(raw))
	}
}

func startFake(t *testing.T, mode string) (*Helper, Status) {
	t.Helper()
	t.Setenv("DATASHIELD_FAKE_HELPER", mode)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	h, st := Start(context.Background(), exe)
	t.Cleanup(h.Close)
	return h, st
}

func TestHelperAnswers(t *testing.T) {
	h, st := startFake(t, "ok")
	if st != StatusOn || h == nil {
		t.Fatalf("status %s", st)
	}
	ctx := context.Background()
	r, err := h.Review(ctx, ReviewInput{Path: "docs/example.env", Setting: "api_key", Lines: []string{"api_key=<20 letters>"}})
	if err != nil || r.Verdict != VerdictExample {
		t.Fatalf("review: %+v %v", r, err)
	}
	r, err = h.Review(ctx, ReviewInput{Path: "prod.env"})
	if err != nil || r.Verdict != VerdictReal {
		t.Fatalf("review: %+v %v", r, err)
	}
	l, err := h.Label(ctx, LabelInput{Name: "a.txt", Text: "salary"})
	if err != nil || l.Label != "payroll" || l.Confidence != "high" {
		t.Fatalf("label: %+v %v", l, err)
	}
}

func TestHelperOddAnswersAreSafe(t *testing.T) {
	h, _ := startFake(t, "odd")
	r, err := h.Review(context.Background(), ReviewInput{Path: "x"})
	if err != nil || r.Verdict != VerdictUnsure || r.Reason != "other" {
		t.Fatalf("review: %+v %v", r, err)
	}
	l, err := h.Label(context.Background(), LabelInput{Name: "x"})
	if err != nil || l.Label != "none" || l.Confidence != "low" {
		t.Fatalf("label: %+v %v", l, err)
	}
}

func TestHelperOff(t *testing.T) {
	if h, st := startFake(t, "off"); h != nil || st != StatusOffAppleIntel {
		t.Fatalf("got %v %s", h, st)
	}
	if h, st := startFake(t, "garbage"); h != nil || st != StatusOffError {
		t.Fatalf("got %v %s", h, st)
	}
	if h, st := Start(context.Background(), "/no/such/datashield-ml"); h != nil || st != StatusOffNoHelper {
		t.Fatalf("got %v %s", h, st)
	}
}

func TestHelperBreaksOnWrongIDOrTimeout(t *testing.T) {
	h, _ := startFake(t, "wrong-id")
	if _, err := h.Review(context.Background(), ReviewInput{Path: "x"}); err == nil {
		t.Fatal("want an error for an answer to another request")
	}
	if _, err := h.Label(context.Background(), LabelInput{Name: "x"}); err == nil {
		t.Fatal("a broken helper must stay broken")
	}

	old := CallTimeout
	CallTimeout = 200 * time.Millisecond
	defer func() { CallTimeout = old }()
	h2, _ := startFake(t, "hang")
	start := time.Now()
	if _, err := h2.Review(context.Background(), ReviewInput{Path: "x"}); err == nil {
		t.Fatal("want a timeout")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("timeout took too long")
	}
}

func TestFindHelper(t *testing.T) {
	t.Setenv("DATASHIELD_ML_HELPER", "")
	if _, err := FindHelper(); err == nil {
		t.Fatal("want an error: no helper next to the test binary")
	}
	exe, _ := os.Executable()
	t.Setenv("DATASHIELD_ML_HELPER", exe)
	if p, err := FindHelper(); err != nil || p != exe {
		t.Fatalf("got %q %v", p, err)
	}
}
