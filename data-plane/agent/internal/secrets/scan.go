// Package secrets finds secrets (API keys, tokens, private keys, passwords) in files
// under the folders that AI tools on this device can reach.
//
// It reports where a secret is and which rule found it, with a keyed fingerprint so the
// same secret can be recognised across files and scans. The secret value itself is never
// stored in a Finding, logged, or returned in an error: it stays on the device.
//
// Rules live in rules.json (embedded). See README.md for the rules and what is skipped.
package secrets

import (
	"bytes"
	"context"
	"datashield/agent/internal/ai"
	"datashield/agent/internal/doctext"
	"datashield/agent/internal/vision"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DefaultMaxFileBytes is the largest file scanned when Options.MaxFileBytes is 0.
const DefaultMaxFileBytes int64 = 1 << 20

// DefaultSkipDirs are the folder names skipped wherever they appear when Options.SkipDirs is
// nil. With Options.Home set, the downloaded-code folders under the home folder are skipped
// too (skip.go).
var DefaultSkipDirs = defaultSkipNames

// Options control a scan.
type Options struct {
	// MaxFileBytes: larger files are skipped. 0 means DefaultMaxFileBytes.
	MaxFileBytes int64
	// FingerprintKey keys the HMAC fingerprints. Required; one per device.
	FingerprintKey []byte
	// SkipDirs: directories not descended into. An entry matches a directory whose path
	// ends with it ("node_modules", "Library/Caches"). nil means the defaults: DefaultSkipDirs
	// and, when Home is set, the downloaded-code folders under it (skip.go); an empty non-nil
	// slice skips nothing. Roots themselves are never skipped.
	SkipDirs []string
	// ExtraSkipDirs are skipped as well as SkipDirs (or the defaults).
	ExtraSkipDirs []string
	// goos picks the system's default skip lists; "" is this computer's (tests set others).
	goos string
	// Home is the home folder. It places the default downloaded-code folders and bounds the
	// search for a code project above a test or docs file. "" turns both off.
	Home string
	// SkipDocuments turns off reading the text of PDF, Word and Excel files (their names are
	// still checked). By default they are read, up to doctext.MaxFileBytes each.
	SkipDocuments bool
	// AI, when set, runs the on-device model checks: it reviews unclear broad-rule findings
	// (may lower them to low, AINote "likely-example") and labels confidential documents
	// (AINote "ai-label"). See aicheck.go. nil scans with the rules alone.
	AI ai.Model
	// AICachePath keeps AI answers between scans so unchanged files aren't asked again.
	AICachePath string
	// Vision, when set, reads the text in photos and in scanned PDFs (photos.go). nil skips
	// photos apart from their names.
	Vision vision.Reader
	// PhotoCachePath keeps each photo's findings (never its text) between scans.
	PhotoCachePath string
	// OnPhotosDeferred, when set, gets the number of photos left for a later scan by the limits.
	OnPhotosDeferred func(n int)
	// OnSkip, when set, is called once for each folder the scan does not walk into.
	OnSkip func(dir string, reason SkipReason)
}

// Finding is one secret found in a file. It never holds the secret value.
type Finding struct {
	Path        string `json:"path"`              // absolute file path
	Line        int    `json:"line"`              // 1-based
	RuleID      string `json:"rule_id"`           // rule that matched
	Fingerprint string `json:"fingerprint"`       // hex HMAC-SHA256(FingerprintKey, rule_id + ":" + value)
	Severity    string `json:"severity"`          // "high" | "medium" | "low"
	AINote      string `json:"ai_note,omitempty"` // set when the on-device AI changed or found it
}

// ErrNoFingerprintKey is returned when Options.FingerprintKey is empty.
var ErrNoFingerprintKey = errors.New("secrets: FingerprintKey is required")

// Scan walks each root and returns the findings, sorted by path, line and rule id.
//
// Symlinks inside a root are not followed (a root that is itself a symlink to a folder
// is walked, because that is the folder the AI tool reaches). Binary files, files larger
// than MaxFileBytes, unreadable files and SkipDirs are skipped. A file or folder reached
// from several roots is scanned once. Roots that do not exist are skipped.
//
// When ctx is cancelled, Scan stops and returns the findings so far with ctx.Err().
func Scan(ctx context.Context, roots []string, opt Options) ([]Finding, error) {
	if len(opt.FingerprintKey) == 0 {
		return nil, ErrNoFingerprintKey
	}
	if opt.MaxFileBytes <= 0 {
		opt.MaxFileBytes = DefaultMaxFileBytes
	}
	s := &scanner{
		ctx:       ctx,
		opt:       opt,
		skipper:   newSkipper(opt),
		projects:  projectCache{},
		seenDirs:  map[fileID]bool{},
		seenFiles: map[fileID]bool{},
		seen:      map[dedupeKey]bool{},
	}
	s.places = newPlaceSeverity(s.skipper.home)
	s.ai = newAIState(opt)
	if s.ai != nil {
		defer s.ai.cache.save()
	}
	s.photos = newPhotoState(opt)
	if s.photos != nil {
		defer s.photos.cache.save()
		if opt.OnPhotosDeferred != nil {
			defer func() { opt.OnPhotosDeferred(s.photos.Deferred) }()
		}
	}
	var err error
	for _, root := range roots {
		if err = ctx.Err(); err != nil {
			break
		}
		if err = s.walkRoot(root); err != nil {
			break
		}
	}
	sort.Slice(s.findings, func(i, j int) bool {
		a, b := s.findings[i], s.findings[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Fingerprint < b.Fingerprint
	})
	return s.findings, err
}

type dedupeKey struct{ path, rule, fp string }

type scanner struct {
	ctx       context.Context
	opt       Options
	skipper   *skipper
	projects  projectCache
	places    placeSeverity
	seenDirs  map[fileID]bool
	seenFiles map[fileID]bool
	seen      map[dedupeKey]bool
	findings  []Finding
	ai        *aiState    // nil without Options.AI
	photos    *photoState // nil without Options.Vision
}

func normalizeSkipDirs(in []string) []string {
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.Trim(filepath.Clean(filepath.FromSlash(d)), string(filepath.Separator))
		if d != "" && d != "." {
			out = append(out, d)
		}
	}
	return out
}

func (s *scanner) skipDir(path string) bool {
	skip, why := s.skipper.skip(path)
	if skip && s.opt.OnSkip != nil {
		s.opt.OnSkip(path, why)
	}
	return skip
}

func (s *scanner) walkRoot(root string) error {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil // no working directory to resolve a relative root against
	}
	walkFrom := abs
	if li, err := os.Lstat(abs); err != nil {
		return nil // missing or unreadable root
	} else if li.Mode()&fs.ModeSymlink != 0 {
		// The root itself is a symlink: walk the folder it points to (a trailing
		// separator makes WalkDir resolve it), keeping paths under the root's name.
		if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
			return nil
		}
		walkFrom = abs + string(filepath.Separator)
	}
	err = filepath.WalkDir(walkFrom, func(path string, d fs.DirEntry, err error) error {
		if cerr := s.ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			return nil // unreadable entry: skip it and carry on
		}
		if d.IsDir() {
			isRoot := path == walkFrom
			if !isRoot && s.skipDir(path) {
				return filepath.SkipDir
			}
			info, err := d.Info()
			if err != nil {
				return filepath.SkipDir
			}
			id := idOf(path, info)
			if s.seenDirs[id] {
				return filepath.SkipDir // already walked under another root
			}
			s.seenDirs[id] = true
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // symlinks (not followed), devices, sockets, pipes
		}
		return s.scanFile(path)
	})
	return err
}

func (s *scanner) scanFile(path string) error {
	f, err := os.Open(path) // #nosec G304 -- scanning files under user-granted folders is the purpose
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	id := idOf(path, info)
	if s.seenFiles[id] {
		return nil // same file reached from another root (or a hard link)
	}
	s.seenFiles[id] = true
	s.fileNameHints(path)
	if s.photos != nil && isPhoto(path) {
		return s.scanPhoto(path, info)
	}
	if !s.opt.SkipDocuments && doctext.Kind(path) != "" {
		return s.scanDocument(path)
	}
	if info.Size() > s.opt.MaxFileBytes {
		return nil
	}
	if s.ai != nil && wantsLabel(path, false) && !s.inCodeProject(path) {
		head := make([]byte, labelTextChars)
		n, _ := f.ReadAt(head, 0)
		if n > 0 && bytes.IndexByte(head[:n], 0) < 0 {
			s.addAIFinding(s.ai.label(s.ctx, s.opt.FingerprintKey, path, info, string(head[:n])))
		}
	}

	m := newFileMatcher(s.opt.FingerprintKey, compiledRules)
	m.codeFile = isCodeFile(path)
	m.capture = s.ai != nil
	matches, err := m.scanReader(s.ctx, io.LimitReader(f, s.opt.MaxFileBytes))
	if err != nil {
		if errors.Is(err, errBinary) {
			return nil
		}
		return err // context cancelled
	}
	s.add(path, matches)
	return nil
}

// scanDocument runs the rules over the text of a PDF, Word or Excel file. A finding's line is
// the page (PDF), paragraph (Word) or row (Excel). Files that can't be read (encrypted,
// damaged, too large) are skipped like binary files.
func (s *scanner) scanDocument(path string) error {
	doc, err := doctext.Extract(path)
	if len(doc.Lines) == 0 && s.photos != nil && doctext.Kind(path) == "pdf" &&
		!errors.Is(err, doctext.ErrEncrypted) && !errors.Is(err, doctext.ErrTooLarge) {
		return s.scanScannedPDF(path) // no text layer: a scan
	}
	if err != nil && len(doc.Lines) == 0 {
		return nil
	}
	if s.ai != nil && !s.inCodeProject(path) {
		if info, err := os.Stat(path); err == nil {
			var b strings.Builder
			for _, l := range doc.Lines {
				if b.Len() >= labelTextChars {
					break
				}
				b.WriteString(l.Text)
				b.WriteByte('\n')
			}
			s.addAIFinding(s.ai.label(s.ctx, s.opt.FingerprintKey, path, info, b.String()))
		}
	}
	m := newFileMatcher(s.opt.FingerprintKey, compiledRules)
	m.capture = s.ai != nil
	matches, err := m.scanLines(s.ctx, doc.Lines)
	if err != nil {
		return err // context cancelled
	}
	s.add(path, matches)
	return nil
}

// add turns a file's matches into findings, setting each one's severity by where the file is.
func (s *scanner) add(path string, matches []match) {
	testDoc := testDocPath(path) && s.projects.inProject(filepath.Dir(path), s.skipper.home)
	allLow := s.places.allLow(path)
	broadHigh := !testDoc && s.places.broadRuleHigh(path)
	for _, mt := range matches {
		severity := mt.rule.Severity
		if mt.severity != "" {
			severity = mt.severity
		}
		switch {
		case testDoc:
			if mt.rule.Fallback {
				continue // the broad rule is off in project tests and docs
			}
			if !keepSeverityInTests[mt.rule.ID] {
				severity = "low"
			}
		case allLow:
			severity = "low" // tokens for a local server that stop working when it closes
		case broadHigh && mt.rule.Fallback:
			severity = "high" // an AI-tool login file or a .env file holds live keys
		}
		note := ""
		if s.ai != nil && mt.rule.Fallback && severity == "medium" && s.ai.review(s.ctx, path, mt) {
			severity, note = "low", AINoteLikelyExample
		}
		k := dedupeKey{path, mt.rule.ID, mt.fp}
		if s.seen[k] {
			continue
		}
		s.seen[k] = true
		s.findings = append(s.findings, Finding{
			Path:        path,
			Line:        mt.line,
			RuleID:      mt.rule.ID,
			Fingerprint: mt.fp,
			Severity:    severity,
			AINote:      note,
		})
	}
}

// inCodeProject reports whether a file is inside a code project (A1 leaves those alone).
func (s *scanner) inCodeProject(path string) bool {
	return s.projects.inProject(filepath.Dir(path), s.skipper.home)
}

func (s *scanner) addAIFinding(f *Finding) {
	if f == nil {
		return
	}
	k := dedupeKey{f.Path, f.RuleID, f.Fingerprint}
	if s.seen[k] {
		return
	}
	s.seen[k] = true
	s.findings = append(s.findings, *f)
}

// fileNameHints reports image, PDF and office files whose name says they hold an ID document
// or a card (rules of kind "file_name"). Only the name is read. The finding is on line 1.
func (s *scanner) fileNameHints(path string) {
	if !isDocumentFile(path) {
		return
	}
	name := []byte(strings.ToLower(filepath.Base(path)))
	for _, r := range compiledRules {
		if r.Kind != "file_name" || !r.re.Match(name) {
			continue
		}
		fp := fingerprint(s.opt.FingerprintKey, r.ID, name)
		k := dedupeKey{path, r.ID, fp}
		if s.seen[k] {
			continue
		}
		s.seen[k] = true
		s.findings = append(s.findings, Finding{Path: path, Line: 1, RuleID: r.ID, Fingerprint: fp, Severity: r.Severity})
	}
}
