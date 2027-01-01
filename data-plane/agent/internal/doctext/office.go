package doctext

import (
	"archive/zip"
	"encoding/xml"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
)

// maxZipEntries: an Office file with more parts than this is not read.
const maxZipEntries = 10000

type zipReader struct {
	z        *zip.Reader
	inflated int64
}

func openZip(r io.ReaderAt, size int64) (*zipReader, error) {
	z, err := zip.NewReader(r, size)
	if err != nil {
		return nil, err
	}
	if len(z.File) > maxZipEntries {
		return nil, errors.New("doctext: too many parts")
	}
	for _, f := range z.File {
		if f.Name == "EncryptedPackage" || f.Name == "EncryptionInfo" {
			return nil, ErrEncrypted
		}
	}
	return &zipReader{z: z}, nil
}

// open returns a part, limited to what is left of MaxInflateBytes.
func (zr *zipReader) open(name string) (io.Reader, func(), error) {
	for _, f := range zr.z.File {
		if f.Name != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, nil, err
		}
		left := MaxInflateBytes - zr.inflated
		if left <= 0 {
			rc.Close()
			return nil, nil, errors.New("doctext: too much compressed data")
		}
		cr := &countingReader{r: io.LimitReader(rc, left), n: &zr.inflated}
		return cr, func() { rc.Close() }, nil
	}
	return nil, nil, errNoPart
}

var errNoPart = errors.New("doctext: part not found")

type countingReader struct {
	r io.Reader
	n *int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	*c.n += int64(k)
	return k, err
}

// names returns the parts whose name starts with prefix and ends with suffix, sorted in
// natural order (sheet2 before sheet10).
func (zr *zipReader) names(prefix, suffix string) []string {
	var out []string
	for _, f := range zr.z.File {
		if strings.HasPrefix(f.Name, prefix) && strings.HasSuffix(f.Name, suffix) {
			out = append(out, f.Name)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) < len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

// extractDOCX returns the paragraphs of the body, headers, footers, footnotes and comments,
// one Line per paragraph, numbered in reading order.
func extractDOCX(r io.ReaderAt, size int64) (Doc, error) {
	zr, err := openZip(r, size)
	if err != nil {
		return Doc{}, err
	}
	parts := []string{"word/document.xml"}
	for _, p := range []string{"word/header", "word/footer"} {
		parts = append(parts, zr.names(p, ".xml")...)
	}
	parts = append(parts, "word/footnotes.xml", "word/endnotes.xml", "word/comments.xml")
	doc := Doc{Unit: Paragraph}
	budget := newBudget()
	n := 0
	for _, name := range parts {
		pr, closeFn, err := zr.open(name)
		if errors.Is(err, errNoPart) {
			continue
		}
		if err != nil {
			return doc, err
		}
		ok, err := wordParagraphs(pr, func(text string) bool {
			n++
			var more bool
			doc.Lines, more = budget.add(doc.Lines, n, text)
			return more
		})
		closeFn()
		if err != nil {
			return doc, err
		}
		if !ok {
			break
		}
	}
	return doc, nil
}

// wordParagraphs calls emit with the text of each w:p element. Tabs and breaks become
// spaces so a number split across runs stays one number. The cells of a table row come as
// one line, "cell | cell", so a heading cell sits next to the number beside it. It stops
// when emit returns false.
func wordParagraphs(r io.Reader, emit func(string) bool) (bool, error) {
	dec := xml.NewDecoder(r)
	var b strings.Builder
	var rows [][]string // one entry per open w:tr
	depth, inText := 0, false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return true, nil
		}
		if err != nil {
			return true, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "tr":
				rows = append(rows, nil)
			case "p":
				if depth == 0 {
					b.Reset()
				}
				depth++
			case "t", "instrText":
				inText = true
			case "tab", "br", "cr":
				b.WriteByte(' ')
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "p":
				depth--
				switch {
				case depth > 0:
					b.WriteByte(' ')
				case len(rows) > 0:
					if s := strings.TrimSpace(b.String()); s != "" {
						rows[len(rows)-1] = append(rows[len(rows)-1], s)
					}
				default:
					if !emit(b.String()) {
						return false, nil
					}
				}
			case "tr":
				if len(rows) == 0 {
					continue
				}
				line := strings.Join(rows[len(rows)-1], " | ")
				rows = rows[:len(rows)-1]
				if len(rows) > 0 { // a table inside a cell: keep it in the outer row
					if line != "" {
						rows[len(rows)-1] = append(rows[len(rows)-1], line)
					}
				} else if !emit(line) {
					return false, nil
				}
			case "t", "instrText":
				inText = false
			}
		case xml.CharData:
			if inText {
				b.Write(t)
			}
		}
	}
}

// extractXLSX returns one Line per row of every sheet. A row after the sheet's first row
// is written "header value" for each cell, with the header taken from the first row of the
// same column, so a "Card number" heading sits next to the numbers under it.
func extractXLSX(r io.ReaderAt, size int64) (Doc, error) {
	zr, err := openZip(r, size)
	if err != nil {
		return Doc{}, err
	}
	shared, err := sharedStrings(zr)
	if err != nil {
		return Doc{}, err
	}
	doc := Doc{Unit: Row}
	budget := newBudget()
	for _, name := range zr.names("xl/worksheets/sheet", ".xml") {
		pr, closeFn, err := zr.open(name)
		if err != nil {
			return doc, err
		}
		ok, err := sheetRows(pr, shared, func(row int, text string) bool {
			var more bool
			doc.Lines, more = budget.add(doc.Lines, row, text)
			return more
		})
		closeFn()
		if err != nil {
			return doc, err
		}
		if !ok {
			break
		}
	}
	return doc, nil
}

func sharedStrings(zr *zipReader) ([]string, error) {
	pr, closeFn, err := zr.open("xl/sharedStrings.xml")
	if errors.Is(err, errNoPart) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer closeFn()
	dec := xml.NewDecoder(pr)
	var out []string
	var b strings.Builder
	inSI, inT := false, false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "si":
				inSI = true
				b.Reset()
			case "t":
				inT = inSI
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "si":
				inSI = false
				out = append(out, b.String())
			case "t":
				inT = false
			}
		case xml.CharData:
			if inT {
				b.Write(t)
			}
		}
	}
}

// columnIndex turns a cell reference ("BC12") into its column number (55), or -1.
func columnIndex(ref string) int {
	col := 0
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		if c < 'A' || c > 'Z' {
			if i == 0 {
				return -1
			}
			return col - 1
		}
		col = col*26 + int(c-'A') + 1
	}
	return col - 1
}

type cell struct {
	col  int
	text string
}

// sheetRows calls emit with each row's line; it stops when emit returns false.
func sheetRows(r io.Reader, shared []string, emit func(int, string) bool) (bool, error) {
	dec := xml.NewDecoder(r)
	var headers map[int]string
	var row []cell
	rowNum, seen := 0, 0
	var cur cell
	var cellType string
	var b strings.Builder
	inValue := false
	flush := func() bool {
		if len(row) == 0 {
			return true
		}
		seen++
		var parts []string
		if headers == nil {
			headers = map[int]string{}
			for _, c := range row {
				headers[c.col] = c.text
				parts = append(parts, c.text)
			}
		} else {
			for _, c := range row {
				if h := headers[c.col]; h != "" {
					parts = append(parts, h+" "+c.text)
				} else {
					parts = append(parts, c.text)
				}
			}
		}
		row = row[:0]
		return emit(rowNum, strings.Join(parts, " | "))
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return flush(), nil
		}
		if err != nil {
			return true, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "row":
				rowNum++
				for _, a := range t.Attr {
					if a.Name.Local == "r" {
						if v, err := strconv.Atoi(a.Value); err == nil && v > 0 {
							rowNum = v
						}
					}
				}
			case "c":
				cur = cell{col: -1}
				cellType = ""
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "r":
						cur.col = columnIndex(a.Value)
					case "t":
						cellType = a.Value
					}
				}
				if cur.col < 0 {
					cur.col = len(row)
				}
			case "v", "t":
				inValue = true
				b.Reset()
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "v", "t":
				inValue = false
				v := b.String()
				if cellType == "s" {
					if i, err := strconv.Atoi(v); err == nil && i >= 0 && i < len(shared) {
						v = shared[i]
					}
				}
				cur.text += v
			case "c":
				if strings.TrimSpace(cur.text) != "" {
					row = append(row, cur)
				}
			case "row":
				if !flush() {
					return false, nil
				}
			}
		case xml.CharData:
			if inValue {
				b.Write(t)
			}
		}
	}
}
