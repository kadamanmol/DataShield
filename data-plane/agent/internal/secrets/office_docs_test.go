package secrets

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Small builders for PDF, Word and Excel files (the doctext package tests the readers in
// depth; these check the scanner runs every rule on their text).

func zipBytes(t *testing.T, parts map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(parts))
	for k := range parts {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		w, err := zw.Create(k)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(parts[k]))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func testDOCX(t *testing.T, paragraphs ...string) string {
	var b strings.Builder
	for _, p := range paragraphs {
		if cells := strings.Split(p, "\t"); len(cells) > 1 { // a table row
			b.WriteString("<w:tbl><w:tr>")
			for _, c := range cells {
				b.WriteString("<w:tc><w:p><w:r><w:t>" + xmlText(c) + "</w:t></w:r></w:p></w:tc>")
			}
			b.WriteString("</w:tr></w:tbl>")
			continue
		}
		b.WriteString("<w:p><w:r><w:t>" + xmlText(p) + "</w:t></w:r></w:p>")
	}
	return string(zipBytes(t, map[string]string{
		"word/document.xml": `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` +
			b.String() + `</w:body></w:document>`,
	}))
}

func testXLSX(t *testing.T, rows ...[]string) string {
	var b strings.Builder
	b.WriteString(`<worksheet><sheetData>`)
	for i, r := range rows {
		fmt.Fprintf(&b, `<row r="%d">`, i+1)
		for j, c := range r {
			fmt.Fprintf(&b, `<c r="%c%d" t="inlineStr"><is><t>%s</t></is></c>`, 'A'+j, i+1, xmlText(c))
		}
		b.WriteString(`</row>`)
	}
	b.WriteString(`</sheetData></worksheet>`)
	return string(zipBytes(t, map[string]string{"xl/worksheets/sheet1.xml": b.String()}))
}

func xmlText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// testPDF writes one page per entry, each line on its own text line, Flate-compressed.
func testPDF(pages ...[]string) string {
	var objs []string
	add := func(s string) int { objs = append(objs, s); return len(objs) }
	add("<< /Type /Catalog /Pages 2 0 R >>")
	add("")
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	var kids []string
	for _, lines := range pages {
		var c strings.Builder
		c.WriteString("BT /F1 10 Tf 72 760 Td 12 TL\n")
		for _, l := range lines {
			c.WriteString("(" + strings.NewReplacer("(", `\(`, ")", `\)`).Replace(l) + ") Tj T*\n")
		}
		c.WriteString("ET")
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		zw.Write([]byte(c.String()))
		zw.Close()
		content := add(fmt.Sprintf("<< /Filter /FlateDecode /Length %d >>\nstream\n%s\nendstream", z.Len(), z.Bytes()))
		kids = append(kids, fmt.Sprintf("%d 0 R", add(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /Contents %d 0 R >>", content))))
	}
	objs[1] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d /Resources << /Font << /F1 3 0 R >> >> >>", strings.Join(kids, " "), len(kids))
	var b strings.Builder
	b.WriteString("%PDF-1.4\n")
	for i, o := range objs {
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	b.WriteString("trailer\n<< /Root 1 0 R >>\n%%EOF\n")
	return b.String()
}

// TestOfficeDocuments: cards, IDs and keys inside PDF, Word and Excel files are found, with
// the page, paragraph or row as the line; look-alikes in the same formats are not.
func TestOfficeDocuments(t *testing.T) {
	home := t.TempDir()
	d := newDocGen(77)
	card := spaced(d.card("4", 16), 4, 4, 4, 4)
	aad := spaced(d.aadhaar(), 4, 4, 4)
	m1, m2 := d.mrz()
	key := "AKIA" + d.g.s("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
	padding := strings.Repeat("Statement line with nothing in it. ", 40000) // over 1 MB of text
	files := map[string]string{
		"Documents/bank/statement.pdf": testPDF(
			[]string{"Monthly statement", padding[:2000]},
			[]string{"Primary card", card, "Valid thru 09/29"},
		),
		"Documents/ids/kyc.docx":        testDOCX(t, "KYC for the flat", "Aadhaar\t"+aad, "PAN\t"+d.pan(), m1, m2),
		"Documents/finance/cards.xlsx":  testXLSX(t, []string{"Bank", "Card number", "CVV"}, []string{"HDFC", card, "123"}),
		"Desktop/handover.docx":         testDOCX(t, "Deploy notes", "aws_access_key_id = "+key),
		"Documents/big-report.pdf":      testPDF([]string{padding}, []string{"Debit card " + card}),
		"code/app/docs/manual.pdf":      testPDF([]string{"Example card: " + card}),
		"Documents/invoice-2026-11.pdf": testPDF([]string{"Invoice", "Order " + d.card("4", 16), "Phone 98765 43210", "GSTIN 27" + d.pan() + "1Z5"}),
		"Documents/contacts.xlsx":       testXLSX(t, []string{"Name", "Phone", "Order id"}, []string{"Asha", "9876543210", d.card("4", 16)}),
		"Documents/minutes.docx":        testDOCX(t, "Met on 2026-12-01", "Ticket 4827 3916 5027 1234 closed"),
	}
	for rel, body := range files {
		writeFile(t, filepath.Join(home, rel), body)
	}
	writeFile(t, filepath.Join(home, "code/app/pyproject.toml"), "[project]\n")

	var got []string
	for _, f := range scanDir(t, Options{Home: home}, home) {
		rel, _ := filepath.Rel(home, f.Path)
		got = append(got, fmt.Sprintf("%s %d %s %s", rel, f.Line, f.RuleID, f.Severity))
	}
	sort.Strings(got)
	want := []string{
		"Desktop/handover.docx 2 aws-access-key-id medium",
		"Documents/bank/statement.pdf 2 card-number high",
		"Documents/big-report.pdf 2 card-number high",
		"Documents/finance/cards.xlsx 2 card-number high",
		"Documents/ids/kyc.docx 2 aadhaar-number high",
		"Documents/ids/kyc.docx 3 pan-number medium",
		"Documents/ids/kyc.docx 5 passport-mrz high",
		"code/app/docs/manual.pdf 1 card-number low",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// SkipDocuments turns reading off; names are still checked.
	if got := scanDir(t, Options{Home: home, SkipDocuments: true}, home); len(got) != 0 {
		t.Errorf("SkipDocuments: got %d findings, want 0", len(got))
	}
}

// TestDocumentsAreNotUploadedAsText: a finding from a document holds no text from it.
func TestDocumentFindingHoldsNoText(t *testing.T) {
	dir := t.TempDir()
	d := newDocGen(5)
	card := d.card("4", 16)
	writeFile(t, filepath.Join(dir, "c.xlsx"), testXLSX(t, []string{"Card"}, []string{card}))
	fs := scanDir(t, Options{}, dir)
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1", len(fs))
	}
	raw := fmt.Sprintf("%+v", fs[0])
	if strings.Contains(raw, card) || strings.Contains(raw, card[len(card)-4:]+"\"") {
		t.Fatalf("finding holds card digits: %s", raw)
	}
}

func TestDamagedDocumentIsSkipped(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "broken.pdf"), "%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 9 0 R")
	writeFile(t, filepath.Join(dir, "broken.docx"), "PK\x03\x04 not really a zip")
	if err := os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := scanDir(t, Options{}, dir); len(got) != 0 {
		t.Fatalf("got %d findings, want 0", len(got))
	}
}
