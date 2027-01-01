// Package ai talks to DataShield's on-device model helper (datashield-ml), a small Swift
// program that runs Apple's on-device language model (AI layer parts A1 and A2). The helper
// answers from fixed lists only: a verdict on an unclear secret finding, or a label for a
// document. Nothing here sends anything off the Mac.
//
// The helper speaks JSON lines on stdin and stdout, one request and one answer at a time.
// Every call has a timeout; a helper that fails, hangs or answers outside the lists is
// stopped and the scan carries on with the rules alone.
package ai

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

// Status says whether AI checks ran on this Mac, as uploaded with a scan.
type Status string

const (
	StatusOn            Status = "on"
	StatusOffSettings   Status = "off-settings"           // "ai": false in the settings file
	StatusOffNoHelper   Status = "off-helper-missing"     // the helper isn't installed
	StatusOffDevice     Status = "off-not-supported"      // Intel Mac, macOS before 26, or no model
	StatusOffAppleIntel Status = "off-apple-intelligence" // Apple Intelligence is turned off
	StatusOffNotReady   Status = "off-model-not-ready"    // the model is still downloading
	StatusOffError      Status = "off-error"              // the helper failed
)

// Verdicts for a secret finding (A2).
const (
	VerdictReal    = "real"
	VerdictExample = "example"
	VerdictTest    = "test"
	VerdictUnsure  = "unsure"
)

var verdicts = map[string]bool{VerdictReal: true, VerdictExample: true, VerdictTest: true, VerdictUnsure: true}

var reasons = map[string]bool{
	"placeholder": true, "documentation": true, "test-data": true, "sample-config": true, "looks-live": true, "other": true,
}

// Labels for a document (A1). "none" means not confidential.
var Labels = map[string]bool{
	"payroll": true, "medical": true, "personal-data": true, "legal": true, "hr": true,
	"financial": true, "business": true, "none": true,
}

var confidences = map[string]bool{"high": true, "medium": true, "low": true}

// ReviewInput is what the model sees of an unclear secret: no value, only its shape.
type ReviewInput struct {
	Path    string   `json:"path"`    // relative to the home folder
	Setting string   `json:"setting"` // the setting name, when the rule found one
	Lines   []string `json:"lines"`   // up to 3 lines before and after, values hidden
}

type ReviewResult struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
}

// LabelInput is a document's name and the start of its text.
type LabelInput struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

type LabelResult struct {
	Label      string `json:"label"`
	Confidence string `json:"confidence"`
}

// Model is what the scanner uses. *Helper implements it; tests use stand-ins.
type Model interface {
	Review(ctx context.Context, in ReviewInput) (ReviewResult, error)
	Label(ctx context.Context, in LabelInput) (LabelResult, error)
}

// ErrUnavailable means the helper isn't running; the scan goes on without AI.
var ErrUnavailable = errors.New("ai: on-device model not available")

// CallTimeout bounds one request to the helper.
var CallTimeout = 20 * time.Second

// HelperName is the helper's file name, installed next to the agent.
const HelperName = "datashield-ml"

// FindHelper returns the helper's path: DATASHIELD_ML_HELPER, then next to the agent binary.
func FindHelper() (string, error) {
	if p := os.Getenv("DATASHIELD_ML_HELPER"); p != "" {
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

// Helper is a running datashield-ml process.
type Helper struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    *bufio.Reader
	nextID int
	broken bool
}

type request struct {
	ID int    `json:"id"`
	Op string `json:"op"`
	*ReviewInput
	*LabelInput
}

type response struct {
	ID        int    `json:"id"`
	Error     string `json:"error,omitempty"`
	Available *bool  `json:"available,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Verdict   string `json:"verdict,omitempty"`
	Label     string `json:"label,omitempty"`
	Conf      string `json:"confidence,omitempty"`
}

// maxAnswerBytes bounds one answer line from the helper.
const maxAnswerBytes = 64 << 10

// Start runs the helper and asks whether the model is available. On any status but
// StatusOn the helper is stopped and nil is returned with that status.
func Start(ctx context.Context, path string) (*Helper, Status) {
	cmd := exec.CommandContext(ctx, path) // #nosec G204 -- our own helper, found next to the agent
	cmd.Stderr = io.Discard
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, StatusOffError
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, StatusOffError
	}
	if err := cmd.Start(); err != nil {
		return nil, StatusOffNoHelper
	}
	h := &Helper{cmd: cmd, in: in, out: bufio.NewReaderSize(out, 4096)}
	var r response
	if err := h.call(ctx, "status", nil, nil, &r); err != nil || r.Available == nil {
		h.Close()
		return nil, StatusOffError
	}
	if !*r.Available {
		h.Close()
		switch r.Reason {
		case "apple-intelligence-off":
			return nil, StatusOffAppleIntel
		case "model-not-ready":
			return nil, StatusOffNotReady
		default:
			return nil, StatusOffDevice
		}
	}
	return h, StatusOn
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

func (h *Helper) call(ctx context.Context, op string, rev *ReviewInput, lab *LabelInput, r *response) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.broken {
		return ErrUnavailable
	}
	h.nextID++
	id := h.nextID
	line, err := json.Marshal(request{ID: id, Op: op, ReviewInput: rev, LabelInput: lab})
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
			return fmt.Errorf("ai: helper: %w", err)
		}
	case <-ctx.Done():
		h.breakLocked()
		return fmt.Errorf("ai: helper did not answer: %w", ctx.Err())
	}
	if r.ID != id {
		h.breakLocked()
		return errors.New("ai: helper answered out of order")
	}
	if r.Error != "" {
		return fmt.Errorf("ai: helper: %s", r.Error)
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

// Review asks for a verdict on an unclear secret. Answers outside the lists count as unsure.
func (h *Helper) Review(ctx context.Context, in ReviewInput) (ReviewResult, error) {
	var r response
	if err := h.call(ctx, "review", &in, nil, &r); err != nil {
		return ReviewResult{}, err
	}
	out := ReviewResult{Verdict: r.Verdict, Reason: r.Reason}
	if !verdicts[out.Verdict] {
		out.Verdict = VerdictUnsure
	}
	if !reasons[out.Reason] {
		out.Reason = "other"
	}
	return out, nil
}

// Label asks for a document's label. Answers outside the lists count as "none", low.
func (h *Helper) Label(ctx context.Context, in LabelInput) (LabelResult, error) {
	var r response
	if err := h.call(ctx, "label", nil, &in, &r); err != nil {
		return LabelResult{}, err
	}
	out := LabelResult{Label: r.Label, Confidence: r.Conf}
	if !Labels[out.Label] {
		out.Label = "none"
	}
	if !confidences[out.Confidence] {
		out.Confidence = "low"
	}
	return out, nil
}
