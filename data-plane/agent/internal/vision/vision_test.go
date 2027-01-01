package vision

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

// The test binary stands in for the Swift helper when DATASHIELD_FAKE_VISION is set.
func TestMain(m *testing.M) {
	if mode := os.Getenv("DATASHIELD_FAKE_VISION"); mode != "" {
		fake(mode)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func fake(mode string) {
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		var req map[string]any
		_ = json.Unmarshal(in.Bytes(), &req)
		id := req["id"]
		var out map[string]any
		switch req["op"] {
		case "status":
			out = map[string]any{"id": id, "available": mode != "off"}
		case "image":
			switch {
			case mode == "hang":
				time.Sleep(time.Hour)
			case strings.HasSuffix(req["path"].(string), "tiny.png"):
				out = map[string]any{"id": id, "skipped": "too-small"}
			default:
				out = map[string]any{"id": id, "lines": []string{"DEBIT", "VALID THRU 09/29"}}
			}
		case "pdf":
			out = map[string]any{"id": id, "pages": [][]string{{"page one"}, {"page two"}}}
		}
		raw, _ := json.Marshal(out)
		fmt.Println(string(raw))
	}
}

func start(t *testing.T, mode string) *Helper {
	t.Helper()
	t.Setenv("DATASHIELD_FAKE_VISION", mode)
	exe, _ := os.Executable()
	h, _ := Start(context.Background(), exe)
	t.Cleanup(h.Close)
	return h
}

func TestReads(t *testing.T) {
	h := start(t, "ok")
	if h == nil {
		t.Fatal("not started")
	}
	lines, err := h.Image(context.Background(), "/p/card.jpg")
	if err != nil || len(lines) != 2 || lines[1] != "VALID THRU 09/29" {
		t.Fatalf("%v %v", lines, err)
	}
	if _, err := h.Image(context.Background(), "/p/tiny.png"); err != ErrSkipped {
		t.Fatalf("want ErrSkipped, got %v", err)
	}
	pages, err := h.PDF(context.Background(), "/p/scan.pdf", 3)
	if err != nil || len(pages) != 2 || pages[1][0] != "page two" {
		t.Fatalf("%v %v", pages, err)
	}
}

func TestOffAndHang(t *testing.T) {
	if h := start(t, "off"); h != nil {
		t.Fatal("started although unavailable")
	}
	if h, err := Start(context.Background(), "/no/such/datashield-vision"); h != nil || err == nil {
		t.Fatal("started a missing helper")
	}
	old := CallTimeout
	CallTimeout = 200 * time.Millisecond
	defer func() { CallTimeout = old }()
	h := start(t, "hang")
	if _, err := h.Image(context.Background(), "/p/x.jpg"); err == nil {
		t.Fatal("want a timeout")
	}
	if _, err := h.Image(context.Background(), "/p/x.jpg"); err != ErrUnavailable {
		t.Fatalf("a helper that hung must stay stopped, got %v", err)
	}
}
