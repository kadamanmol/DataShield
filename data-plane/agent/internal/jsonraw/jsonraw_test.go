package jsonraw

import (
	"strings"
	"testing"
)

func TestWalkReportsSpansAndPaths(t *testing.T) {
	raw := []byte(` {"a": "x\"y", "b": [1, -2.5e3, {"c": true, "d": null}], "e\u00e9": {}} `)
	var got []string
	err := Walk(raw, func(tk Token) {
		kind := string(tk.Kind)
		if tk.IsKey {
			kind = "key"
		}
		got = append(got, kind+" "+PathString(tk.Path)+" "+string(raw[tk.Start:tk.End]))
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`key  "a"`, `s .a "x\"y"`, `key  "b"`, `n .b[0] 1`, `n .b[1] -2.5e3`,
		`key .b[2] "c"`, `key .b[2] "d"`, `{ .b[2] {"c": true, "d": null}`,
		`[ .b [1, -2.5e3, {"c": true, "d": null}]`, `key  "e\u00e9"`, `{ .eé {}`,
		`{  {"a": "x\"y", "b": [1, -2.5e3, {"c": true, "d": null}], "e\u00e9": {}}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestWalkRejectsBadJSON(t *testing.T) {
	for _, s := range []string{``, `{`, `{"a"}`, `{"a":1,}`, `[1 2]`, `"abc`, `{} x`, `nul`, `{1:2}`} {
		if err := Walk([]byte(s), func(Token) {}); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestStringsAndSplice(t *testing.T) {
	if s, err := DecodeString([]byte(`"a\nb\u0041"`)); err != nil || s != "a\nbA" {
		t.Fatalf("%q %v", s, err)
	}
	if got := string(EncodeString("<a & b>\n")); got != `"<a & b>\n"` {
		t.Fatalf("encode %s", got)
	}
	out := Splice([]byte("0123456789"), []Edit{{Start: 7, End: 9, New: []byte("X")}, {Start: 1, End: 3, New: []byte("YY")}})
	if string(out) != "0YY3456X9" {
		t.Fatalf("splice %s", out)
	}
	if !PathIs([]PathElem{{Key: "a", Obj: true}, {Index: 2}}, "a", nil) || PathIs([]PathElem{{Index: 2}}, "a") {
		t.Fatal("PathIs")
	}
}
