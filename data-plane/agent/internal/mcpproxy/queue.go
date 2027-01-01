package mcpproxy

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Queue files, in the agent's data folder (next to agent.json).
const (
	QueueFile   = "mcp-events.jsonl"
	rotatedFile = "mcp-events.jsonl.1"       // the previous queue file, after a rotation
	sendingFile = "mcp-events.sending.jsonl" // events taken for upload and not yet accepted
	lockFile    = "mcp-events.lock"
	uploadLock  = "mcp-events.upload.lock"
	// reportedFile marks that the last upload listed wrapped servers, so the next scan reports
	// it when none are left.
	reportedFile = "mcp-wrapped-reported"
)

// MaxQueueBytes: the queue file is rotated (one old file kept) before it grows past this.
const MaxQueueBytes = 5 << 20

// MaxSendingEvents bounds the events kept for upload while the server can't be reached; the
// oldest are dropped first.
const MaxSendingEvents = 20000

// Queue is the local event queue. Every proxy process appends to it; uploads drain it. Files are
// owner-only (0600) and hold only events: never an argument, a result or a matched value.
type Queue struct {
	Dir      string
	MaxBytes int64 // 0: MaxQueueBytes
}

func (q *Queue) path(name string) string { return filepath.Join(q.Dir, name) }

// Append adds one event, rotating the file first if the event would take it past the limit.
func (q *Queue) Append(ev Event) error {
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if err := os.MkdirAll(q.Dir, 0o700); err != nil {
		return err
	}
	unlock, err := lockPath(q.path(lockFile))
	if err != nil {
		return err
	}
	defer unlock()
	limit := q.MaxBytes
	if limit <= 0 {
		limit = MaxQueueBytes
	}
	path := q.path(QueueFile)
	if fi, err := os.Stat(path); err == nil && fi.Size() > 0 && fi.Size()+int64(len(line)) > limit {
		if err := os.Rename(path, q.path(rotatedFile)); err != nil {
			return err
		}
	}
	return appendPrivate(path, line)
}

// appendPrivate appends to a file, creating it 0600 and tightening a looser mode.
func appendPrivate(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- the agent's own queue file
	if err != nil {
		return err
	}
	if fi, err := f.Stat(); err == nil && fi.Mode().Perm() != 0o600 {
		_ = f.Chmod(0o600)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// take moves the queued events (the rotated file first) behind those already waiting in the
// sending file and returns everything waiting, oldest first, at most MaxSendingEvents. Lines
// that aren't events are dropped.
func (q *Queue) take() ([]Event, error) {
	unlock, err := lockPath(q.path(lockFile))
	if err != nil {
		return nil, err
	}
	for _, name := range []string{rotatedFile, QueueFile} {
		raw, err := os.ReadFile(q.path(name)) // #nosec G304 -- the agent's own queue file
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = appendPrivate(q.path(sendingFile), raw)
		}
		if err == nil {
			err = os.Remove(q.path(name))
		}
		if err != nil {
			unlock()
			return nil, err
		}
	}
	unlock()

	raw, err := os.ReadFile(q.path(sendingFile)) // #nosec G304 -- the agent's own queue file
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Event
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		var ev Event
		if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.ID != "" {
			out = append(out, ev)
		}
	}
	if len(out) > MaxSendingEvents {
		out = out[len(out)-MaxSendingEvents:]
	}
	return out, q.keep(out)
}

// keep rewrites the sending file with exactly these events (none removes it).
func (q *Queue) keep(evs []Event) error {
	path := q.path(sendingFile)
	if len(evs) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	var b bytes.Buffer
	for _, ev := range evs {
		line, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Pending counts the events waiting (queue, rotated and sending files), without moving them.
func (q *Queue) Pending() int {
	n := 0
	for _, name := range []string{sendingFile, rotatedFile, QueueFile} {
		raw, err := os.ReadFile(q.path(name)) // #nosec G304 -- the agent's own queue file
		if err == nil {
			n += bytes.Count(raw, []byte{'\n'})
		}
	}
	return n
}

// NewUUID is a random (version 4) UUID.
func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
