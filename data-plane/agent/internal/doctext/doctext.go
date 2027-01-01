// Package doctext pulls the text out of PDF, Word (.docx) and Excel (.xlsx) files so the
// secret scanner can run its line rules on it. It uses the standard library only.
//
// Every reader is bounded: a file may be at most MaxFileBytes, the text it yields at most
// MaxTextBytes, and compressed parts are never inflated past MaxInflateBytes, so a crafted
// file (a zip or Flate bomb) can't exhaust memory. Malformed files give an error, never a
// panic. Text is kept in memory only; nothing is written to disk.
package doctext

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// MaxFileBytes: larger documents are not read.
	MaxFileBytes int64 = 25 << 20
	// MaxTextBytes: text past this is dropped (the findings before it are kept).
	MaxTextBytes = 4 << 20
	// MaxInflateBytes: the most decompressed data read from one document.
	MaxInflateBytes int64 = 64 << 20
)

// ErrEncrypted means the document is password-protected and was not read.
var ErrEncrypted = errors.New("doctext: document is encrypted")

// ErrTooLarge means the document is larger than MaxFileBytes.
var ErrTooLarge = errors.New("doctext: document too large")

// Unit says what a Line's number counts.
type Unit string

const (
	Page      Unit = "page"      // PDF
	Paragraph Unit = "paragraph" // Word
	Row       Unit = "row"       // Excel
)

// Line is one piece of text with its place in the document (1-based).
type Line struct {
	N    int
	Text string
}

// Doc is a document's text.
type Doc struct {
	Unit  Unit
	Lines []Line
}

// Kind returns the reader for a path ("pdf", "docx", "xlsx"), or "" when there is none.
func Kind(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".pdf":
		return "pdf"
	case ".docx", ".docm":
		return "docx"
	case ".xlsx", ".xlsm":
		return "xlsx"
	}
	return ""
}

// Extract reads the document at path. It returns ErrTooLarge, ErrEncrypted or another
// error for files it can't read.
func Extract(path string) (doc Doc, err error) {
	kind := Kind(path)
	if kind == "" {
		return Doc{}, fmt.Errorf("doctext: no reader for %s", filepath.Ext(path))
	}
	f, err := os.Open(path) // #nosec G304 -- scanning files under user-granted folders is the purpose
	if err != nil {
		return Doc{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Doc{}, err
	}
	if info.Size() > MaxFileBytes {
		return Doc{}, ErrTooLarge
	}
	defer func() {
		// A malformed file must never stop a scan.
		if r := recover(); r != nil {
			doc, err = Doc{}, fmt.Errorf("doctext: malformed %s file", kind)
		}
	}()
	switch kind {
	case "pdf":
		raw, err := io.ReadAll(io.LimitReader(f, MaxFileBytes))
		if err != nil {
			return Doc{}, err
		}
		return extractPDF(raw)
	case "docx":
		return extractDOCX(f, info.Size())
	default:
		return extractXLSX(f, info.Size())
	}
}

// ligatures spells out the joined letters PDFs often use, so "identiﬁcation" reads as words.
var ligatures = strings.NewReplacer("\ufb00", "ff", "\ufb01", "fi", "\ufb02", "fl", "\ufb03", "ffi", "\ufb04", "ffl", "\ufb05", "st", "\ufb06", "st")

// textBudget caps the text kept from one document.
type textBudget struct{ left int }

func newBudget() *textBudget { return &textBudget{left: MaxTextBytes} }

// add appends a line if the budget allows; it reports false once the budget is spent.
func (b *textBudget) add(lines []Line, n int, text string) ([]Line, bool) {
	text = strings.TrimSpace(ligatures.Replace(strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' ' // a line never holds a line break or control character
		}
		return r
	}, text)))
	if text == "" {
		return lines, b.left > 0
	}
	if len(text) > b.left {
		return lines, false
	}
	b.left -= len(text)
	return append(lines, Line{N: n, Text: text}), true
}
