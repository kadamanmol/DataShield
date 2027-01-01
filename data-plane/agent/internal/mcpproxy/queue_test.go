package mcpproxy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testEvent(i int) Event {
	return Event{
		ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), At: "2027-01-01T12:00:00Z",
		ToolID: "cursor", ServerName: "fetch", Direction: ToServer, Method: "tools/call", ToolName: "fetch",
		Action: ActionLogged, Rules: []RuleHit{{RuleID: "github-token", Severity: "high", Count: 1}},
	}
}

// unixPerms: Windows has no Unix file modes (the queue sits in the user's own profile folder,
// which only they can read), so mode checks run elsewhere only.
const unixPerms = runtime.GOOS != "windows"

func TestQueueFilesArePrivate(t *testing.T) {
	if !unixPerms {
		t.Skip("Unix file modes; Windows keeps the queue in the user's profile folder")
	}
	q := &Queue{Dir: filepath.Join(t.TempDir(), "DataShield")}
	if err := q.Append(testEvent(1)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{QueueFile, lockFile} {
		fi, err := os.Stat(filepath.Join(q.Dir, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, fi.Mode(), err)
		}
	}
	if fi, _ := os.Stat(q.Dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", fi.Mode())
	}
	// A queue file someone loosened is tightened on the next write.
	path := filepath.Join(q.Dir, QueueFile)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := q.Append(testEvent(2)); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode after append %v", fi.Mode())
	}
	if q.Pending() != 2 {
		t.Fatalf("pending %d", q.Pending())
	}
}

func TestQueueRotates(t *testing.T) {
	q := &Queue{Dir: t.TempDir(), MaxBytes: 1000}
	line := len(mustJSON(testEvent(0))) + 1
	n := 25
	for i := 0; i < n; i++ {
		if err := q.Append(testEvent(i)); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(filepath.Join(q.Dir, QueueFile)); err != nil || fi.Size() > 1000 {
			t.Fatalf("queue file %d bytes after %d events", fi.Size(), i+1)
		}
	}
	rot, err := os.Stat(filepath.Join(q.Dir, rotatedFile))
	if err != nil || (unixPerms && rot.Mode().Perm() != 0o600) {
		t.Fatalf("rotated file: %v", err)
	}
	perFile := 1000 / line
	evs, err := q.take()
	if err != nil {
		t.Fatal(err)
	}
	// Only the current and the previous file are kept: the newest events, in order.
	if len(evs) < perFile || len(evs) > 2*perFile || evs[len(evs)-1].ID != testEvent(n-1).ID {
		t.Fatalf("took %d events (per file %d), last %s", len(evs), perFile, evs[len(evs)-1].ID)
	}
	for i := 1; i < len(evs); i++ {
		if evs[i-1].ID >= evs[i].ID {
			t.Fatal("events out of order")
		}
	}
	for _, name := range []string{QueueFile, rotatedFile} {
		if _, err := os.Stat(filepath.Join(q.Dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s still there", name)
		}
	}
	if fi, _ := os.Stat(filepath.Join(q.Dir, sendingFile)); unixPerms && fi.Mode().Perm() != 0o600 {
		t.Fatal("sending file mode")
	}
}

func TestQueueTakeSkipsBrokenLinesAndKeeps(t *testing.T) {
	q := &Queue{Dir: t.TempDir()}
	_ = q.Append(testEvent(1))
	f, _ := os.OpenFile(filepath.Join(q.Dir, QueueFile), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString("{broken\n\n")
	_ = f.Close()
	_ = q.Append(testEvent(2))
	evs, err := q.take()
	if err != nil || len(evs) != 2 {
		t.Fatalf("%d events, %v", len(evs), err)
	}
	if err := q.keep(evs[1:]); err != nil {
		t.Fatal(err)
	}
	_ = q.Append(testEvent(3))
	evs, _ = q.take()
	if len(evs) != 2 || evs[0].ID != testEvent(2).ID || evs[1].ID != testEvent(3).ID {
		t.Fatalf("%+v", evs)
	}
	raw, _ := os.ReadFile(filepath.Join(q.Dir, sendingFile))
	if strings.Contains(string(raw), "broken") {
		t.Fatal("broken line kept")
	}
	_ = q.keep(nil)
	if _, err := os.Stat(filepath.Join(q.Dir, sendingFile)); !os.IsNotExist(err) {
		t.Fatal("empty sending file not removed")
	}
}

func TestNewUUID(t *testing.T) {
	a, b := NewUUID(), NewUUID()
	if !uuidRe.MatchString(a) || a == b || a[14] != '4' {
		t.Fatalf("%s %s", a, b)
	}
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
