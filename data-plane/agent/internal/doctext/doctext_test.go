package doctext

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testCard    = "4539 1488 0343 6467" // made up; passes the Luhn check
	testAadhaar = "4827 3916 5027"      // made up; passes the Verhoeff check
)

func texts(d Doc) []string {
	var out []string
	for _, l := range d.Lines {
		out = append(out, fmt.Sprintf("%d: %s", l.N, l.Text))
	}
	return out
}

func mustExtract(t *testing.T, path string) Doc {
	t.Helper()
	d, err := Extract(path)
	if err != nil {
		t.Fatalf("Extract(%s): %v", filepath.Base(path), err)
	}
	return d
}

func wantLines(t *testing.T, d Doc, want ...string) {
	t.Helper()
	got := strings.Join(texts(d), "\n")
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in:\n%s", w, got)
		}
	}
}

func TestKind(t *testing.T) {
	for path, want := range map[string]string{
		"a.pdf": "pdf", "B.PDF": "pdf", "c.docx": "docx", "d.docm": "docx", "e.xlsx": "xlsx",
		"f.xlsm": "xlsx", "g.doc": "", "h.xls": "", "i.txt": "", "j": "",
	} {
		if got := Kind(path); got != want {
			t.Errorf("Kind(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestSamples(t *testing.T) {
	cases := []struct {
		file string
		unit Unit
		want []string
	}{
		{"reportlab-subset-font.pdf", Page, []string{"1: Card number: " + testCard, "1: Aadhaar: " + testAadhaar, "1: PAN: BNZPK4821M"}},
		{"pypdf-compressed.pdf", Page, []string{"1: Cover page", "2: Card number: " + testCard}},
		{"libreoffice.pdf", Page, []string{"1: Card number", "1: " + testCard, "1: Aadhaar " + testAadhaar}},
		{"libreoffice.docx", Paragraph, []string{"Card number | " + testCard, "PAN | BNZPK4821M", "Aadhaar " + testAadhaar, "Confidential"}},
		{"libreoffice.xlsx", Row, []string{"2: Name Me | Card number " + testCard, "3: Name Joint | Card number 4539148803436467", "2: Aadhaar " + testAadhaar + " | PAN BNZPK4821M"}},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			d := mustExtract(t, filepath.Join("testdata", c.file))
			if d.Unit != c.unit {
				t.Errorf("unit %s, want %s", d.Unit, c.unit)
			}
			wantLines(t, d, c.want...)
		})
	}
}

func TestEncryptedPDF(t *testing.T) {
	if _, err := Extract(filepath.Join("testdata", "encrypted.pdf")); !errors.Is(err, ErrEncrypted) {
		t.Fatalf("err = %v, want ErrEncrypted", err)
	}
}

func TestWord(t *testing.T) {
	body := wordPara("Travel notes") +
		wordPara("Card ", "4539 1488 ", "0343 6467") + // a number split over runs
		"<w:tbl>" + wordRow("Aadhaar", testAadhaar) + wordRow("PAN", "BNZPK4821M") + "</w:tbl>" +
		`<w:p><w:r><w:t>a</w:t><w:tab/><w:t>b</w:t><w:br/><w:t>c</w:t></w:r></w:p>`
	header := `<w:hdr ` + wordNS + `>` + wordPara("Passport P1234567") + `</w:hdr>`
	d := mustExtract(t, makeDOCX(t, body, map[string]string{"word/header1.xml": header}))
	want := []string{"1: Travel notes", "2: Card " + testCard, "3: Aadhaar | " + testAadhaar, "4: PAN | BNZPK4821M", "5: a b c", "6: Passport P1234567"}
	if got := texts(d); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestExcelHeadersAndSheets(t *testing.T) {
	path := makeXLSX(t,
		[][]string{{"Name", "Card number", "Expiry"}, {"Me", testCard, "09/29"}, {"Joint", "=4539148803436467"}, {"", "", "note"}},
		[][]string{{"Aadhaar"}, {testAadhaar}},
	)
	d := mustExtract(t, path)
	wantLines(t, d,
		"1: Name | Card number | Expiry",
		"2: Name Me | Card number "+testCard+" | Expiry 09/29",
		"3: Name Joint | Card number 4539148803436467",
		"4: Expiry note",
		"1: Aadhaar",
		"2: Aadhaar "+testAadhaar,
	)
}

func TestColumnIndex(t *testing.T) {
	for ref, want := range map[string]int{"A1": 0, "B7": 1, "Z3": 25, "AA1": 26, "BC12": 54, "1": -1, "": -1} {
		if got := columnIndex(ref); got != want {
			t.Errorf("columnIndex(%q) = %d, want %d", ref, got, want)
		}
	}
}

func TestSimplePDF(t *testing.T) {
	for _, flate := range []bool{false, true} {
		path := simplePDF(t, flate, []string{"Cover"}, []string{"Statement", "Card (debit): " + testCard, `back\slash`})
		d := mustExtract(t, path)
		wantLines(t, d, "1: Cover", "2: Statement", "2: Card (debit): "+testCard, `2: back\slash`)
	}
}

func TestPDFWithToUnicodeAndHexStrings(t *testing.T) {
	// Two-byte codes (as in an embedded subset font) mapped by a ToUnicode CMap; the text is
	// written as hex strings inside a TJ array with kerning and a word gap.
	cmap := "/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n" +
		"1 begincodespacerange <0000> <FFFF> endcodespacerange\n" +
		"2 beginbfchar <0003> <0020> <0024> <0041> endbfchar\n" +
		"1 beginbfrange <0013> <001C> <0030> endbfrange\n" +
		"1 beginbfrange <0044> <0046> [<0061> <0062> <0063>] endbfrange\n" +
		"endcmap end end\n"
	enc := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			switch {
			case r == ' ':
				b.WriteString("0003")
			case r == 'A':
				b.WriteString("0024")
			case r >= '0' && r <= '9':
				fmt.Fprintf(&b, "%04X", 0x13+int(r-'0'))
			case r >= 'a' && r <= 'c':
				fmt.Fprintf(&b, "%04X", 0x44+int(r-'a'))
			}
		}
		return "<" + b.String() + ">"
	}
	p := &pdfBuilder{}
	catalog := p.add("")
	pages := p.add("")
	cm := p.stream("", []byte(cmap), true)
	font := p.add(fmt.Sprintf("<< /Type /Font /Subtype /Type0 /BaseFont /ABCDEF+Sans /Encoding /Identity-H /ToUnicode %d 0 R >>", cm))
	content := fmt.Sprintf("BT /F2+0 10 Tf 1 0 0 1 72 700 Tm [%s -20 %s] TJ 0 -14 Td [%s -300 %s] TJ ET",
		enc("Aab"), enc("c 12"), enc("4539"), enc("1488 0343 6467"))
	c := p.stream("", []byte(content), true)
	page := p.add(fmt.Sprintf("<< /Type /Page /Parent %d 0 R /Resources << /Font << /F2+0 %d 0 R >> >> /Contents [%d 0 R] >>", pages, font, c))
	p.objs[catalog-1] = fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R >>", pages)
	p.objs[pages-1] = fmt.Sprintf("<< /Type /Pages /Kids [%d 0 R] /Count 1 >>", page)
	d := mustExtract(t, writeFile(t, "cid.pdf", p.bytes(catalog)))
	wantLines(t, d, "1: Aabc 12", "1: 4539 1488 0343 6467")
}

func TestPDFObjectStreamAndASCII85(t *testing.T) {
	// The page and its parent live inside an object stream, as in PDF 1.5 files; the content
	// stream is ASCII85 then Flate encoded, as reportlab writes it.
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	zw.Write([]byte("BT /F1 12 Tf (PAN: BNZPK4821M) Tj ET"))
	zw.Close()
	var a85 bytes.Buffer
	enc := newASCII85(&a85)
	enc.Write(z.Bytes())
	enc.Close()
	objs := []string{
		"<< /Type /Pages /Kids [4 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 3 0 R /Contents 5 0 R >>",
	}
	header := fmt.Sprintf("3 0 4 %d ", len(objs[0])+1)
	body := header + objs[0] + " " + objs[1]
	var raw bytes.Buffer
	raw.WriteString("%PDF-1.5\n")
	fmt.Fprintf(&raw, "1 0 obj\n<< /Type /Catalog /Pages 3 0 R >>\nendobj\n")
	fmt.Fprintf(&raw, "2 0 obj\n<< /Type /ObjStm /N 2 /First %d /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(header), len(body), body)
	fmt.Fprintf(&raw, "5 0 obj\n<< /Filter [/ASCII85Decode /FlateDecode] /Length %d >>\nstream\n%s~>\nendstream\nendobj\n", a85.Len()+2, a85.String())
	raw.WriteString("trailer\n<< /Root 1 0 R >>\n%%EOF\n")
	d := mustExtract(t, writeFile(t, "objstm.pdf", raw.Bytes()))
	wantLines(t, d, "1: PAN: BNZPK4821M")
}

func TestPDFWithUnsupportedFilterGivesNoText(t *testing.T) {
	p := &pdfBuilder{}
	catalog := p.add("")
	pages := p.add("")
	c := p.add("<< /Filter /LZWDecode /Length 4 >>\nstream\nabcd\nendstream")
	page := p.add(fmt.Sprintf("<< /Type /Page /Parent %d 0 R /Contents %d 0 R >>", pages, c))
	p.objs[catalog-1] = fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R >>", pages)
	p.objs[pages-1] = fmt.Sprintf("<< /Type /Pages /Kids [%d 0 R] /Count 1 >>", page)
	d := mustExtract(t, writeFile(t, "lzw.pdf", p.bytes(catalog)))
	if len(d.Lines) != 0 {
		t.Fatalf("got text from an LZW stream: %v", texts(d))
	}
}

func TestTooLarge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.pdf")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("%PDF-1.4\n")
	if err := f.Truncate(MaxFileBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := Extract(path); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestZipBombIsCapped(t *testing.T) {
	// A Word file whose document.xml inflates to far more than MaxInflateBytes.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("word/document.xml")
	w.Write([]byte(`<w:document ` + wordNS + `><w:body><w:p><w:r><w:t>`))
	chunk := bytes.Repeat([]byte("A"), 1<<20)
	for i := int64(0); i < MaxInflateBytes/(1<<20)+8; i++ {
		w.Write(chunk)
	}
	zw.Close()
	if buf.Len() > int(MaxFileBytes) {
		t.Fatalf("test file is %d bytes, over the file limit", buf.Len())
	}
	d, _ := Extract(writeFile(t, "bomb.docx", buf.Bytes()))
	total := 0
	for _, l := range d.Lines {
		total += len(l.Text)
	}
	if total > MaxTextBytes {
		t.Fatalf("kept %d bytes of text, over MaxTextBytes", total)
	}
}

func TestFlateBombIsCapped(t *testing.T) {
	var z bytes.Buffer
	zw, _ := zlib.NewWriterLevel(&z, zlib.BestCompression)
	zw.Write([]byte("BT ("))
	chunk := bytes.Repeat([]byte("7"), 1<<20)
	for i := int64(0); i < MaxInflateBytes/(1<<20)+8; i++ {
		zw.Write(chunk)
	}
	zw.Write([]byte(") Tj ET"))
	zw.Close()
	p := &pdfBuilder{}
	catalog := p.add("")
	pages := p.add("")
	c := p.add(fmt.Sprintf("<< /Filter /FlateDecode /Length %d >>\nstream\n%s\nendstream", z.Len(), z.Bytes()))
	page := p.add(fmt.Sprintf("<< /Type /Page /Parent %d 0 R /Contents %d 0 R >>", pages, c))
	p.objs[catalog-1] = fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R >>", pages)
	p.objs[pages-1] = fmt.Sprintf("<< /Type /Pages /Kids [%d 0 R] /Count 1 >>", page)
	d, _ := Extract(writeFile(t, "bomb.pdf", p.bytes(catalog)))
	for _, l := range d.Lines {
		if len(l.Text) > MaxTextBytes {
			t.Fatalf("line of %d bytes", len(l.Text))
		}
	}
}

func TestEncryptedOffice(t *testing.T) {
	// Password-protected Office files are an OLE container, not a zip; a zip holding an
	// EncryptedPackage part is refused as well.
	path := writeZip(t, "locked.docx", map[string]string{"EncryptedPackage": "x", "EncryptionInfo": "y"})
	if _, err := Extract(path); !errors.Is(err, ErrEncrypted) {
		t.Fatalf("err = %v, want ErrEncrypted", err)
	}
	ole := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, make([]byte, 600)...)
	if _, err := Extract(writeFile(t, "locked.xlsx", ole)); err == nil {
		t.Fatal("an OLE file read as a workbook")
	}
}

// TestDamagedFilesNeverPanic cuts and flips bytes in every sample and checks Extract returns.
func TestDamagedFilesNeverPanic(t *testing.T) {
	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(7))
	n := 0
	for _, e := range entries {
		kind := Kind(e.Name())
		if kind == "" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("testdata", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 60; i++ {
			b := append([]byte{}, raw...)
			switch i % 3 {
			case 0:
				b = b[:rng.Intn(len(b))]
			case 1:
				for j := 0; j < 1+rng.Intn(20); j++ {
					b[rng.Intn(len(b))] = byte(rng.Intn(256))
				}
			case 2:
				k := rng.Intn(len(b))
				b = append(b[:k], b[min(len(b), k+rng.Intn(500)):]...)
			}
			path := writeFile(t, fmt.Sprintf("damaged-%d.%s", i, kind), b)
			Extract(path) // must not panic or hang
			n++
		}
	}
	if n == 0 {
		t.Fatal("no samples")
	}
}

func TestNotAPDF(t *testing.T) {
	if _, err := Extract(writeFile(t, "fake.pdf", []byte("hello, not a pdf"))); err == nil {
		t.Fatal("a text file read as a PDF")
	}
}

func TestLigaturesAndControlCharacters(t *testing.T) {
	var lines []Line
	lines, _ = newBudget().add(lines, 1, "Identi\ufb01cation\tno.\n\x00 A1234567")
	if len(lines) != 1 || lines[0].Text != "Identification no.   A1234567" {
		t.Fatalf("got %q", lines)
	}
}

func TestPDFFormObjects(t *testing.T) {
	// A page draws a form object (as stamps and repeated headers are drawn) that draws
	// another one; a form that draws itself must not loop.
	p := &pdfBuilder{}
	catalog := p.add("")
	pages := p.add("")
	font := p.add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	inner := p.stream(fmt.Sprintf("/Type /XObject /Subtype /Form /Resources << /Font << /F1 %d 0 R >> >>", font),
		[]byte("BT /F1 9 Tf (Aadhaar "+testAadhaar+") Tj ET /Me Do"), true)
	outer := p.stream(fmt.Sprintf("/Type /XObject /Subtype /Form /Resources << /XObject << /In %d 0 R >> /Font << /F1 %d 0 R >> >>", inner, font),
		[]byte("BT /F1 9 Tf (Stamp) Tj ET /In Do"), true)
	p.objs[inner-1] = strings.Replace(p.objs[inner-1], "/Resources <<", fmt.Sprintf("/Resources << /XObject << /Me %d 0 R >>", inner), 1)
	content := p.stream("", []byte("BT /F1 11 Tf (Page text) Tj ET /Fm1 Do /Img Do"), false)
	img := p.stream("/Type /XObject /Subtype /Image /Width 1 /Height 1", []byte{0}, false)
	page := p.add(fmt.Sprintf("<< /Type /Page /Parent %d 0 R /Contents %d 0 R /Resources << /Font << /F1 %d 0 R >> /XObject << /Fm1 %d 0 R /Img %d 0 R >> >> >>",
		pages, content, font, outer, img))
	p.objs[catalog-1] = fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R >>", pages)
	p.objs[pages-1] = fmt.Sprintf("<< /Type /Pages /Kids [%d 0 R] /Count 1 >>", page)
	d := mustExtract(t, writeFile(t, "forms.pdf", p.bytes(catalog)))
	want := "1: Page text\n1: Stamp\n1: Aadhaar " + testAadhaar
	if got := strings.Join(texts(d), "\n"); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}
