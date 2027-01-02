package doctext

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

// TestToUnicodeBfrangeTerminates guards the fix for the ToUnicode CMap infinite loop: a bfrange
// whose hi is at the top of the uint32 space (and whose hi-lo passes the 65535 guard) used to
// spin forever, because `code++` wraps 0xFFFFFFFF back to 0 and code <= hi stays true.
func TestToUnicodeBfrangeTerminates(t *testing.T) {
	cm := "begincmap\n" +
		"1 begincodespacerange <00000000> <FFFFFFFF> endcodespacerange\n" +
		"1 beginbfrange <FFFF0000> <FFFFFFFF> <0041> endbfrange\n" +
		"endcmap\n"
	done := make(chan *cmap, 1)
	go func() { done <- parseCMap([]byte(cm)) }()
	select {
	case c := <-done:
		if c == nil {
			t.Fatal("parseCMap returned nil")
		}
		if n := len(c.m); n == 0 || n > maxCMapEntries {
			t.Fatalf("map has %d entries, want 1..%d", n, maxCMapEntries)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("parseCMap did not terminate: bfrange uint32 wrap")
	}
}

// TestToUnicodeManyRangesCapped confirms the total-entry cap: many wide ranges can't grow the
// map without bound.
func TestToUnicodeManyRangesCapped(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("begincmap\n1 begincodespacerange <00000000> <FFFFFFFF> endcodespacerange\n")
	for i := 0; i < 64; i++ { // 64 * 65536 = 4M entries requested, cap is 1M
		fmt.Fprintf(&b, "1 beginbfrange <%08X> <%08X> <0041> endbfrange\n", i<<16, (i<<16)+0xFFFF)
	}
	b.WriteString("endcmap\n")
	done := make(chan *cmap, 1)
	go func() { done <- parseCMap(b.Bytes()) }()
	select {
	case c := <-done:
		if len(c.m) > maxCMapEntries {
			t.Fatalf("map grew to %d, over cap %d", len(c.m), maxCMapEntries)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("parseCMap did not terminate")
	}
}

// TestParsePathologicalPDFIsBounded guards the fix for quadratic object parsing: a multi-MB file
// packed with "n g obj" tokens and no endobj/stream must parse in roughly linear time. Before
// the fix each object ran reStreamKw.FindIndex to EOF (O(n^2), ~minutes).
func TestParsePathologicalPDFIsBounded(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	for i := 0; b.Len() < 2<<20; i++ {
		fmt.Fprintf(&b, "%d 0 obj\n", i+1) // no endobj, no stream, no dictionary
	}
	raw := b.Bytes()
	done := make(chan struct{})
	start := time.Now()
	go func() {
		_, _ = extractPDF(raw)
		close(done)
	}()
	select {
	case <-done:
		t.Logf("parsed %d-byte pathological PDF in %s", len(raw), time.Since(start))
	case <-time.After(20 * time.Second):
		t.Fatalf("extractPDF of a %d-byte pathological PDF did not finish in 20s", len(raw))
	}
}

// TestParsePathologicalStreamsBounded guards the endstream window bound: a run of "<< >> stream"
// objects with no endstream must also parse quickly.
func TestParsePathologicalStreamsBounded(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	for i := 0; b.Len() < 2<<20; i++ {
		fmt.Fprintf(&b, "%d 0 obj\n<< >>\nstream\nxx\n", i+1) // no endstream, no endobj
	}
	raw := b.Bytes()
	done := make(chan struct{})
	start := time.Now()
	go func() {
		_, _ = extractPDF(raw)
		close(done)
	}()
	select {
	case <-done:
		t.Logf("parsed %d-byte stream-heavy PDF in %s", len(raw), time.Since(start))
	case <-time.After(20 * time.Second):
		t.Fatalf("extractPDF of a %d-byte stream-heavy PDF did not finish in 20s", len(raw))
	}
}
