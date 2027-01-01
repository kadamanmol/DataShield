package doctext

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/ascii85"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeZip writes a zip file with the given parts (name to content) and returns its path.
func writeZip(t *testing.T, name string, parts map[string]string, order ...string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if len(order) == 0 {
		for k := range parts {
			order = append(order, k)
		}
	}
	for _, k := range order {
		w, err := zw.Create(k)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(parts[k])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const wordNS = `xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"`

// wordPara is one paragraph; runs are split as given, to test numbers split across runs.
func wordPara(runs ...string) string {
	var b strings.Builder
	b.WriteString("<w:p>")
	for _, r := range runs {
		fmt.Fprintf(&b, `<w:r><w:t xml:space="preserve">%s</w:t></w:r>`, xmlEscape(r))
	}
	b.WriteString("</w:p>")
	return b.String()
}

func wordRow(cells ...string) string {
	var b strings.Builder
	b.WriteString("<w:tr>")
	for _, c := range cells {
		b.WriteString("<w:tc>" + wordPara(c) + "</w:tc>")
	}
	b.WriteString("</w:tr>")
	return b.String()
}

func makeDOCX(t *testing.T, body string, extra map[string]string) string {
	t.Helper()
	parts := map[string]string{
		"[Content_Types].xml": `<?xml version="1.0"?><Types/>`,
		"word/document.xml":   `<?xml version="1.0"?><w:document ` + wordNS + `><w:body>` + body + `</w:body></w:document>`,
	}
	for k, v := range extra {
		parts[k] = v
	}
	return writeZip(t, "doc.docx", parts)
}

// makeXLSX writes a workbook. Each sheet is a list of rows; a cell starting with "=" is an
// inline number, any other cell is a shared string.
func makeXLSX(t *testing.T, sheets ...[][]string) string {
	t.Helper()
	var shared []string
	index := map[string]int{}
	parts := map[string]string{"[Content_Types].xml": `<?xml version="1.0"?><Types/>`}
	for si, rows := range sheets {
		var b strings.Builder
		b.WriteString(`<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`)
		for ri, row := range rows {
			fmt.Fprintf(&b, `<row r="%d">`, ri+1)
			for ci, c := range row {
				ref := fmt.Sprintf("%c%d", 'A'+ci, ri+1)
				if c == "" {
					continue
				}
				if strings.HasPrefix(c, "=") {
					fmt.Fprintf(&b, `<c r="%s"><v>%s</v></c>`, ref, c[1:])
					continue
				}
				i, ok := index[c]
				if !ok {
					i = len(shared)
					index[c] = i
					shared = append(shared, c)
				}
				fmt.Fprintf(&b, `<c r="%s" t="s"><v>%d</v></c>`, ref, i)
			}
			b.WriteString("</row>")
		}
		b.WriteString("</sheetData></worksheet>")
		parts[fmt.Sprintf("xl/worksheets/sheet%d.xml", si+1)] = b.String()
	}
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">`)
	for _, s := range shared {
		sb.WriteString("<si><t>" + xmlEscape(s) + "</t></si>")
	}
	sb.WriteString("</sst>")
	parts["xl/sharedStrings.xml"] = sb.String()
	return writeZip(t, "book.xlsx", parts)
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	for _, r := range s {
		switch r {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// pdfBuilder writes a small but well-formed PDF, with an xref table and trailer.
type pdfBuilder struct {
	objs []string
}

func (p *pdfBuilder) add(body string) int {
	p.objs = append(p.objs, body)
	return len(p.objs)
}

func (p *pdfBuilder) stream(dict string, data []byte, flate bool) int {
	if flate {
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		zw.Write(data)
		zw.Close()
		data = z.Bytes()
		dict += " /Filter /FlateDecode"
	}
	return p.add(fmt.Sprintf("<< %s /Length %d >>\nstream\n%s\nendstream", dict, len(data), data))
}

func (p *pdfBuilder) bytes(root int) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offs := make([]int, len(p.objs))
	for i, o := range p.objs {
		offs[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	x := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(p.objs)+1)
	for _, o := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(p.objs)+1, root, x)
	return b.Bytes()
}

// pdfString escapes s as a PDF literal string.
func pdfLiteral(s string) string {
	r := strings.NewReplacer(`\`, `\\`, "(", `\(`, ")", `\)`)
	return "(" + r.Replace(s) + ")"
}

// simplePDF makes a PDF whose pages each hold the given lines in a base-14 font.
func simplePDF(t *testing.T, flate bool, pages ...[]string) string {
	t.Helper()
	p := &pdfBuilder{}
	catalog := p.add("") // filled below
	pagesObj := p.add("")
	font := p.add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	var kids []string
	for _, lines := range pages {
		var c strings.Builder
		c.WriteString("BT /F1 11 Tf 72 760 Td 14 TL\n")
		for i, l := range lines {
			if i > 0 {
				c.WriteString("T*\n")
			}
			c.WriteString(pdfLiteral(l) + " Tj\n")
		}
		c.WriteString("ET\n")
		content := p.stream("", []byte(c.String()), flate)
		page := p.add(fmt.Sprintf("<< /Type /Page /Parent %d 0 R /Contents %d 0 R >>", pagesObj, content))
		kids = append(kids, fmt.Sprintf("%d 0 R", page))
	}
	p.objs[catalog-1] = fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R >>", pagesObj)
	p.objs[pagesObj-1] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d /Resources << /Font << /F1 %d 0 R >> >> >>",
		strings.Join(kids, " "), len(kids), font)
	return writeFile(t, "doc.pdf", p.bytes(catalog))
}

func writeFile(t *testing.T, name string, b []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// newASCII85 wraps encoding/ascii85 so tests read like the PDF filter name.
func newASCII85(w *bytes.Buffer) interface {
	Write([]byte) (int, error)
	Close() error
} {
	return ascii85.NewEncoder(w)
}
