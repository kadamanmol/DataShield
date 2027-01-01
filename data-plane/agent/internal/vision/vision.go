// Package vision talks to DataShield's photo text reader (datashield-vision), a small Swift
// program that reads the text in photos and in scanned PDF pages with Apple's Vision
// framework (sensitive files step 3). The text comes back to the scanner in memory only; this
// package never writes it anywhere.
//
// The helper speaks JSON lines on stdin and stdout, one request and one answer at a time.
// Every call has a timeout; a helper that fails or hangs is stopped and the scan carries on
// without photos.
package vision

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// Reader reads the text of a photo or of a scanned PDF's first pages.
type Reader interface {
	// Image returns the photo's text lines, top to bottom. ErrSkipped: too small, unreadable.
	Image(ctx context.Context, path string) ([]string, error)
	// PDF returns the text lines of each of the first maxPages pages.
	PDF(ctx context.Context, path string, maxPages int) ([][]string, error)
}

// ErrSkipped means the helper chose not to read the file (too small, unreadable, locked).
var ErrSkipped = errors.New("vision: file skipped")

// ErrUnavailable means the helper is stopped.
var ErrUnavailable = errors.New("vision: photo reader not available")

// CallTimeout bounds one photo or PDF.
var CallTimeout = 60 * time.Second

// HelperName is the helper's file name, installed next to the agent.
const HelperName = "datashield-vision"

// FindHelper returns the helper's path: DATASHIELD_VISION_HELPER, then next to the agent.
func FindHelper() (string, error) {
	if p := os.Getenv("DATASHIELD_VISION_HELPER"); p != "" {
		return p, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	p := filepath.Join(filepath.Dir(exe), HelperName)
	if _, err := os.Stat(p); err != nil {
		return "", err
	}
	return p, nil
}

// Helper is a running datashield-vision process.
type Helper struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    *bufio.Reader
	nextID int
	broken bool
}

type request struct {
	ID       int    `json:"id"`
	Op       string `json:"op"`
	Path     string `json:"path,omitempty"`
	MaxPages int    `json:"max_pages,omitempty"`
}

type response struct {
	ID        int        `json:"id"`
	Error     string     `json:"error,omitempty"`
	Skipped   string     `json:"skipped,omitempty"`
	Available *bool      `json:"available,omitempty"`
	Lines     []string   `json:"lines,omitempty"`
	Pages     [][]string `json:"pages,omitempty"`
}

// maxAnswerBytes bounds one answer line from the helper (three pages of text at most).
const maxAnswerBytes = 2 << 20

// Start runs the helper and checks that it answers. It returns nil when it can't run.
func Start(ctx context.Context, path string) (*Helper, error) {
	cmd := exec.CommandContext(ctx, path) // #nosec G204 -- our own helper, found next to the agent
	cmd.Stderr = io.Discard
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	h := &Helper{cmd: cmd, in: in, out: bufio.NewReaderSize(out, 64<<10)}
	var r response
	if err := h.call(ctx, request{Op: "status"}, &r); err != nil || r.Available == nil || !*r.Available {
		h.Close()
		if err == nil {
			err = ErrUnavailable
		}
		return nil, err
	}
	return h, nil
}

// Close stops the helper.
func (h *Helper) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.broken = true
	if h.in != nil {
		_ = h.in.Close()
	}
	if h.cmd != nil && h.cmd.Process != nil {
		_ = h.cmd.Process.Kill()
		_ = h.cmd.Wait()
	}
}

func (h *Helper) call(ctx context.Context, req request, r *response) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.broken {
		return ErrUnavailable
	}
	h.nextID++
	req.ID = h.nextID
	line, err := json.Marshal(req)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		if _, err := h.in.Write(append(line, '\n')); err != nil {
			done <- err
			return
		}
		raw, err := readLine(h.out, maxAnswerBytes)
		if err != nil {
			done <- err
			return
		}
		done <- json.Unmarshal(raw, r)
	}()
	select {
	case err := <-done:
		if err != nil {
			h.breakLocked()
			return fmt.Errorf("vision: helper: %w", err)
		}
	case <-ctx.Done():
		h.breakLocked()
		return fmt.Errorf("vision: helper did not answer: %w", ctx.Err())
	}
	if r.ID != req.ID {
		h.breakLocked()
		return errors.New("vision: helper answered out of order")
	}
	if r.Skipped != "" {
		return ErrSkipped
	}
	if r.Error != "" {
		return fmt.Errorf("vision: helper: %s", r.Error)
	}
	return nil
}

func (h *Helper) breakLocked() {
	h.broken = true
	if h.cmd != nil && h.cmd.Process != nil {
		_ = h.cmd.Process.Kill()
	}
}

func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		buf = append(buf, chunk...)
		if len(buf) > max {
			return nil, errors.New("answer too long")
		}
		if !isPrefix {
			return buf, nil
		}
	}
}

// Image reads a photo's text.
func (h *Helper) Image(ctx context.Context, path string) ([]string, error) {
	var r response
	if err := h.call(ctx, request{Op: "image", Path: path}, &r); err != nil {
		return nil, err
	}
	return r.Lines, nil
}

// PDF reads the text of a scanned PDF's first pages.
func (h *Helper) PDF(ctx context.Context, path string, maxPages int) ([][]string, error) {
	var r response
	if err := h.call(ctx, request{Op: "pdf", Path: path, MaxPages: maxPages}, &r); err != nil {
		return nil, err
	}
	return r.Pages, nil
}
