package secrets

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"datashield/agent/internal/vision"
)

// fakeVision stands in for the datashield-vision helper: it "reads" a photo by its name.
type fakeVision struct {
	mu     sync.Mutex
	text   map[string][]string // file name -> lines
	pages  map[string][][]string
	images []string
	pdfs   []string
}

func (f *fakeVision) Image(_ context.Context, path string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.images = append(f.images, filepath.Base(path))
	lines, ok := f.text[filepath.Base(path)]
	if !ok {
		return nil, vision.ErrSkipped
	}
	return lines, nil
}

func (f *fakeVision) PDF(_ context.Context, path string, maxPages int) ([][]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pdfs = append(f.pdfs, filepath.Base(path))
	p := f.pages[filepath.Base(path)]
	if len(p) > maxPages {
		p = p[:maxPages]
	}
	return p, nil
}

func group4(s string) string {
	var parts []string
	for i := 0; i < len(s); i += 4 {
		parts = append(parts, s[i:min(i+4, len(s))])
	}
	return strings.Join(parts, " ")
}

func TestPhotos(t *testing.T) {
	home := t.TempDir()
	d := newDocGen(77)
	card := d.card("4", 16)
	aadhaar := d.aadhaar()
	l1, l2 := d.mrz()
	png := "\x89PNG\r\n\x1a\n\x00\x00binary"
	for _, n := range []string{"IMG_0142.jpg", "aadhaar-scan.png", "IMG_0143.HEIC", "receipt.png", "holiday.jpg", "tiny.png", "passport-page.jpeg"} {
		writeFile(t, filepath.Join(home, "Desktop", n), png)
	}
	writeFile(t, filepath.Join(home, "Desktop", "scan.pdf"), testPDF([]string{}))
	writeFile(t, filepath.Join(home, "Pictures/Photos Library.photoslibrary/originals/A/x.heic"), png)

	fv := &fakeVision{
		text: map[string][]string{
			// A card's face: no card word, but an expiry date.
			"IMG_0142.jpg":       {"HDFC BANK", group4(card), "09/29", "A KUMAR"},
			"aadhaar-scan.png":   {"Government of India", "Anil Kumar", group4(aadhaar)},
			"IMG_0143.HEIC":      {"Order", group4(d.card("4", 16))}, // grouped digits, no expiry, no card word
			"receipt.png":        {"Total 4,250.00", "Thank you"},
			"holiday.jpg":        {},
			"passport-page.jpeg": {"REPUBLIC OF INDIA", l1, l2},
		},
		pages: map[string][][]string{
			"scan.pdf": {{"Statement"}, {"Your debit card", group4(d.card("52", 16))}, {"page 3"}, {"page 4"}},
		},
	}
	cache := filepath.Join(t.TempDir(), "photo-cache.json")
	var deferred int
	opt := Options{Home: home, Vision: fv, PhotoCachePath: cache, OnPhotosDeferred: func(n int) { deferred = n }}
	var skipped []string
	opt.OnSkip = func(dir string, why SkipReason) {
		if why == SkipPhotoLibrary {
			skipped = append(skipped, dir)
		}
	}
	var got []string
	for _, f := range scanDir(t, opt, home) {
		got = append(got, fmt.Sprintf("%s %s %s %d", filepath.Base(f.Path), f.RuleID, f.Severity, f.Line))
	}
	sort.Strings(got)
	want := []string{
		"IMG_0142.jpg card-number high 1",
		"aadhaar-scan.png aadhaar-number high 1",
		"aadhaar-scan.png sensitive-file-name low 1",
		"passport-page.jpeg passport-mrz high 1",
		"passport-page.jpeg sensitive-file-name low 1",
		"scan.pdf card-number high 2",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(skipped) != 1 || CountPhotos(skipped[0]) != 1 {
		t.Errorf("Photos library: skipped %v", skipped)
	}
	if deferred != 0 {
		t.Errorf("deferred %d", deferred)
	}
	for _, n := range fv.images {
		if n == "x.heic" {
			t.Error("read a photo inside the Photos library")
		}
	}

	// The second scan reads nothing: every photo's findings come from the cache.
	fv.images, fv.pdfs = nil, nil
	again := scanDir(t, opt, home)
	if len(fv.images)+len(fv.pdfs) != 0 || len(again) != len(want) {
		t.Fatalf("second scan read %v %v and found %d", fv.images, fv.pdfs, len(again))
	}
	// A changed photo is read again.
	writeFile(t, filepath.Join(home, "Desktop", "receipt.png"), png+"changed")
	scanDir(t, opt, home)
	if strings.Join(fv.images, ",") != "receipt.png" {
		t.Errorf("after a change, read %v", fv.images)
	}
}

func TestPhotoLimits(t *testing.T) {
	home := t.TempDir()
	for i := 0; i < 7; i++ {
		writeFile(t, filepath.Join(home, fmt.Sprintf("p%d.png", i)), "\x89PNG\x00")
	}
	old := MaxNewPhotosPerScan
	MaxNewPhotosPerScan = 3
	defer func() { MaxNewPhotosPerScan = old }()
	fv := &fakeVision{text: map[string][]string{}}
	var deferred int
	scanDir(t, Options{Home: home, Vision: fv, OnPhotosDeferred: func(n int) { deferred = n }}, home)
	if len(fv.images) != 3 || deferred != 4 {
		t.Fatalf("read %d, deferred %d", len(fv.images), deferred)
	}
}

func TestNoPhotosWithoutVision(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, "IMG_1.jpg"), "\x89PNG\x00")
	writeFile(t, filepath.Join(home, "scan.pdf"), testPDF([]string{}))
	if fs := scanDir(t, Options{Home: home}, home); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}
