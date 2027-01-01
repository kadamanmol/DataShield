package secrets

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"datashield/agent/internal/doctext"
	"datashield/agent/internal/vision"
)

// Photos and scanned PDFs (sensitive files step 3). With Options.Vision set, the scanner has
// the datashield-vision helper read the text in photos and in the first pages of PDFs that
// have no text layer, and runs every rule on that text. The text stays in memory: only the
// findings (rule, line, fingerprint, severity) are cached between scans, never the text.

// Limits on photo work. Photos past MaxNewPhotosPerScan are read by later scans.
var (
	MaxNewPhotosPerScan = 2000
	MaxPhotoTimePerScan = 30 * time.Minute
	MaxPhotoBytes       = int64(25 << 20)
	ScannedPDFPages     = 3
)

// photoFileExts are the photo kinds the helper reads.
var photoFileExts = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".heic": true, ".heif": true,
	".webp": true, ".tif": true, ".tiff": true,
}

func isPhoto(path string) bool { return photoFileExts[strings.ToLower(filepath.Ext(path))] }

// CountPhotos counts the photo files under dir, for the "left unchecked" line of a scan
// summary. It opens no photo.
func CountPhotos(dir string) int {
	n := 0
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && isPhoto(p) {
			n++
		}
		return nil
	})
	return n
}

var (
	// An expiry date as a card shows it: 09/29, 09 / 2029.
	expiryOnCard = regexp.MustCompile(`\b(0[1-9]|1[0-2])\s?/\s?(\d{2}|20\d{2})\b`)
	// A number printed in groups of four, as on a card's face.
	groupedNumber = regexp.MustCompile(`\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,4}`)
)

// photoState is the photo work of one scan.
type photoState struct {
	reader   vision.Reader
	deadline time.Time
	read     int
	cache    *aiCache // the same small cache file format; holds findings only
	// Count of photos left for the next scan because of the limits.
	Deferred int
}

func newPhotoState(opt Options) *photoState {
	if opt.Vision == nil {
		return nil
	}
	return &photoState{
		reader:   opt.Vision,
		deadline: time.Now().Add(MaxPhotoTimePerScan),
		cache:    loadAICache(opt.PhotoCachePath),
	}
}

// cachedFinding is what the cache keeps of a photo: the findings, never the text.
type cachedFinding struct {
	RuleID      string `json:"rule_id"`
	Line        int    `json:"line"`
	Fingerprint string `json:"fingerprint"`
	Severity    string `json:"severity"`
}

func photoKey(kind, path string, info os.FileInfo) string {
	return fmt.Sprintf("%s|%s|%d|%d", kind, path, info.Size(), info.ModTime().UnixNano())
}

// fromCache adds a photo's cached findings; false when it has not been read before.
func (s *scanner) photoFromCache(key, path string) bool {
	raw, ok := s.photos.cache.get(key)
	if !ok {
		return false
	}
	var cached []cachedFinding
	if json.Unmarshal([]byte(raw), &cached) != nil {
		return false
	}
	for _, c := range cached {
		k := dedupeKey{path, c.RuleID, c.Fingerprint}
		if s.seen[k] {
			continue
		}
		s.seen[k] = true
		s.findings = append(s.findings, Finding{Path: path, Line: c.Line, RuleID: c.RuleID, Fingerprint: c.Fingerprint, Severity: c.Severity})
	}
	return true
}

// photoBudget reports whether one more photo may be read now, counting those left over.
func (s *scanner) photoBudget() bool {
	if s.photos.read >= MaxNewPhotosPerScan || !time.Now().Before(s.photos.deadline) {
		s.photos.Deferred++
		return false
	}
	s.photos.read++
	return true
}

// scanPhoto reads a photo's text with the helper and runs the rules on it. Every finding in
// a photo is on line 1: the photo as a whole.
func (s *scanner) scanPhoto(path string, info os.FileInfo) error {
	if info.Size() > MaxPhotoBytes {
		return nil
	}
	key := photoKey("image", path, info)
	if s.photoFromCache(key, path) {
		return nil
	}
	if !s.photoBudget() {
		return nil
	}
	lines, err := s.photos.reader.Image(s.ctx, path)
	if err != nil {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		if err == vision.ErrSkipped {
			s.photos.cache.put(key, "[]") // too small or unreadable: don't ask again
		}
		return nil
	}
	return s.addPhotoText(key, path, [][]string{lines}, true)
}

// scanScannedPDF reads the first pages of a PDF with no text layer; each finding is on its page.
func (s *scanner) scanScannedPDF(path string) error {
	info, err := os.Stat(path)
	if err != nil || info.Size() > doctext.MaxFileBytes {
		return nil
	}
	key := photoKey("pdf", path, info)
	if s.photoFromCache(key, path) {
		return nil
	}
	if !s.photoBudget() {
		return nil
	}
	pages, err := s.photos.reader.PDF(s.ctx, path, ScannedPDFPages)
	if err != nil {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		if err == vision.ErrSkipped {
			s.photos.cache.put(key, "[]")
		}
		return nil
	}
	return s.addPhotoText(key, path, pages, false)
}

// addPhotoText runs the rules on text read from pictures: pages[i] is page i+1 (a photo has
// one). A card's face seldom says "card": a number printed in groups of four counts as a card
// number when an expiry date is on the same picture.
func (s *scanner) addPhotoText(key, path string, pages [][]string, photo bool) error {
	before := len(s.findings)
	for i, page := range pages {
		var lines []doctext.Line
		expiry := false
		for j, t := range page {
			lines = append(lines, doctext.Line{N: j + 1, Text: t})
			expiry = expiry || expiryOnCard.MatchString(t)
		}
		if expiry {
			for j := range lines {
				if groupedNumber.MatchString(lines[j].Text) {
					lines[j].Text = "card " + lines[j].Text
				}
			}
		}
		m := newFileMatcher(s.opt.FingerprintKey, compiledRules)
		matches, err := m.scanLines(s.ctx, lines)
		if err != nil {
			return err
		}
		// No passport page as read: try the machine-readable lines repaired, after the rest so
		// the two sit next to each other, and keep only a passport page from that pass.
		if !hasRule(matches, "passport-mrz") {
			if extra := mrzCandidates(page); len(extra) > 0 {
				more := append([]doctext.Line{}, lines...)
				for _, t := range extra {
					more = append(more, doctext.Line{N: len(more) + 1, Text: t})
				}
				again, err := newFileMatcher(s.opt.FingerprintKey, compiledRules).scanLines(s.ctx, more)
				if err != nil {
					return err
				}
				for _, mt := range again {
					if mt.rule.ID == "passport-mrz" {
						matches = append(matches, mt)
						break
					}
				}
			}
		}
		for k := range matches {
			if photo {
				matches[k].line = 1
			} else {
				matches[k].line = i + 1
			}
		}
		s.add(path, matches)
	}
	cached := []cachedFinding{}
	for _, f := range s.findings[before:] {
		cached = append(cached, cachedFinding{RuleID: f.RuleID, Line: f.Line, Fingerprint: f.Fingerprint, Severity: f.Severity})
	}
	raw, _ := json.Marshal(cached)
	s.photos.cache.put(key, string(raw))
	return nil
}

func hasRule(ms []match, id string) bool {
	for _, m := range ms {
		if m.rule.ID == id {
			return true
		}
	}
	return false
}
