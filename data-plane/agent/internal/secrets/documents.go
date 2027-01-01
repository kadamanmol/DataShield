package secrets

import (
	"bytes"
	"path/filepath"
	"strings"
)

// Payment cards and identity documents (README.md, "Cards and ID documents"). Their rules sit
// in rules.json like the secret rules; the checks a regex can't make live here: check
// digits, card prefixes, words nearby, and names of image and document files.

// validators check a candidate value; the name is a rule's "validate" field.
var validators = map[string]func([]byte) bool{
	"card":     validCard,
	"verhoeff": func(v []byte) bool { return verhoeffValid(digitsOnly(v)) },
	"mrz-td3":  validMRZLine2,
}

func digitsOnly(v []byte) []byte {
	out := make([]byte, 0, len(v))
	for _, c := range v {
		if c >= '0' && c <= '9' {
			out = append(out, c)
		}
	}
	return out
}

// validCard: 13 to 19 digits with a known card prefix and length, a valid Luhn check, and
// either no separators or groups the way cards are printed (4-4-4-4, 4-4-4-4-3, 4-6-5, 4-6-4).
func validCard(v []byte) bool {
	d := digitsOnly(v)
	if len(d) < 13 || len(d) > 19 || !cardGroupsOK(v) || !cardPrefixOK(string(d)) {
		return false
	}
	return luhnValid(d)
}

func cardGroupsOK(v []byte) bool {
	var sep byte
	var groups []int
	n := 0
	for _, c := range v {
		if c >= '0' && c <= '9' {
			n++
			continue
		}
		if sep != 0 && c != sep {
			return false // mixed separators
		}
		sep = c
		groups = append(groups, n)
		n = 0
	}
	if sep == 0 {
		return true
	}
	groups = append(groups, n)
	switch {
	case len(groups) == 3 && groups[0] == 4 && groups[1] == 6 && (groups[2] == 5 || groups[2] == 4):
		return true // Amex, Diners
	case len(groups) >= 4 && len(groups) <= 5:
		for i, g := range groups {
			if g != 4 && !(i == len(groups)-1 && g >= 1 && g <= 3) {
				return false
			}
		}
		return true
	}
	return false
}

func prefixIn(d string, lo, hi int, width int) bool {
	if len(d) < width {
		return false
	}
	p := 0
	for _, c := range d[:width] {
		p = p*10 + int(c-'0')
	}
	return p >= lo && p <= hi
}

// cardPrefixOK: Visa, Mastercard, American Express, Discover, RuPay, Diners Club and JCB.
func cardPrefixOK(d string) bool {
	n := len(d)
	switch {
	case d[0] == '4':
		return n == 13 || n == 16 || n == 19 // Visa
	case prefixIn(d, 51, 55, 2) || prefixIn(d, 2221, 2720, 4):
		return n == 16 // Mastercard
	case prefixIn(d, 34, 34, 2) || prefixIn(d, 37, 37, 2):
		return n == 15 // American Express
	case prefixIn(d, 6011, 6011, 4) || prefixIn(d, 644, 649, 3) || prefixIn(d, 65, 65, 2):
		return n >= 16 && n <= 19 // Discover, RuPay 65
	case prefixIn(d, 60, 60, 2) || prefixIn(d, 81, 82, 2) || prefixIn(d, 508, 508, 3):
		return n == 16 // RuPay
	case prefixIn(d, 300, 305, 3) || prefixIn(d, 36, 36, 2) || prefixIn(d, 38, 39, 2):
		return n >= 14 && n <= 19 // Diners Club
	case prefixIn(d, 3528, 3589, 4):
		return n >= 16 && n <= 19 // JCB
	}
	return false
}

func luhnValid(d []byte) bool {
	sum, double := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		x := int(d[i] - '0')
		if double {
			x *= 2
			if x > 9 {
				x -= 9
			}
		}
		sum += x
		double = !double
	}
	return sum%10 == 0
}

var verhoeffD = [10][10]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5}, {2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
	{3, 4, 0, 1, 2, 8, 9, 5, 6, 7}, {4, 0, 1, 2, 3, 9, 5, 6, 7, 8}, {5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
	{6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3}, {8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
	{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
}
var verhoeffP = [8][10]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4}, {5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
	{8, 9, 1, 6, 0, 4, 3, 5, 2, 7}, {9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
	{2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
}

// verhoeffValid: the check Aadhaar numbers carry in their last digit.
func verhoeffValid(d []byte) bool {
	if len(d) == 0 {
		return false
	}
	c := 0
	for i := 0; i < len(d); i++ {
		c = verhoeffD[c][verhoeffP[i%8][int(d[len(d)-1-i]-'0')]]
	}
	return c == 0
}

// mrzValue: 0-9 as themselves, A-Z as 10-35, '<' as 0 (ICAO 9303).
func mrzValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'A' && c <= 'Z':
		return int(c-'A') + 10
	}
	return 0
}

func mrzCheck(field []byte, check byte) bool {
	if check < '0' || check > '9' {
		return false
	}
	weights := [3]int{7, 3, 1}
	sum := 0
	for i, c := range field {
		sum += mrzValue(c) * weights[i%3]
	}
	return sum%10 == int(check-'0')
}

// validMRZLine2 checks the second machine-readable line of a passport page (TD3, 44
// characters): document number, birth date, expiry date and the composite check digit.
func validMRZLine2(v []byte) bool {
	l := bytes.TrimRight(v, " \t\r")
	if len(l) != 44 {
		return false
	}
	composite := append(append(append([]byte{}, l[0:10]...), l[13:20]...), l[21:43]...)
	return mrzCheck(l[0:9], l[9]) && mrzCheck(l[13:19], l[19]) && mrzCheck(l[21:27], l[27]) &&
		mrzCheck(composite, l[43])
}

// knownTestCards are numbers payment companies publish for developers; they are reported low.
var knownTestCards = map[string]bool{
	"4111111111111111": true, "4242424242424242": true, "4012888888881881": true,
	"4000056655665556": true, "4000000000000002": true, "4000000000000077": true,
	"5555555555554444": true, "5105105105105100": true, "5200828282828210": true,
	"2223003122003222": true, "378282246310005": true, "371449635398431": true,
	"6011111111111117": true, "6011000990139424": true, "3056930009020004": true,
	"36227206271667": true, "3566002020360505": true, "6200000000000005": true,
}

// hasContextWord reports whether a context word starts at a word boundary in lower (the
// lower-cased line). Words of three letters or fewer must also end at one ("pan", "cvv").
func hasContextWord(lower []byte, words [][]byte) bool {
	for _, w := range words {
		for off := 0; ; {
			i := bytes.Index(lower[off:], w)
			if i < 0 {
				break
			}
			i += off
			end := i + len(w)
			startOK := i == 0 || !isASCIILetter(lower[i-1])
			endOK := len(w) > 3 || end == len(lower) || !isASCIILetter(lower[end])
			if startOK && endOK {
				return true
			}
			off = i + 1
		}
	}
	return false
}

// wordSet finds the same words as hasContextWord in one pass over the line: only positions
// that start a word and hold one of the words' first bytes are compared. Lines are scanned for
// every context rule (and the lines before), so this is on the hot path of a scan.
type wordSet struct {
	words [][]byte
	first [256]bool
}

func newWordSet(words [][]byte) wordSet {
	s := wordSet{words: words}
	for _, w := range words {
		if len(w) > 0 {
			s.first[w[0]] = true
		}
	}
	return s
}

// in reports what hasContextWord(lower, s.words) reports.
func (s *wordSet) in(lower []byte) bool {
	if len(s.words) == 0 {
		return false
	}
	for i := 0; i < len(lower); i++ {
		if !s.first[lower[i]] || (i > 0 && isASCIILetter(lower[i-1])) {
			continue
		}
		for _, w := range s.words {
			if !bytes.HasPrefix(lower[i:], w) {
				continue
			}
			end := i + len(w)
			if len(w) > 3 || end == len(lower) || !isASCIILetter(lower[end]) {
				return true
			}
		}
	}
	return false
}

func isASCIILetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// documentFileExts: file kinds a name hint looks at (images, PDFs, office documents).
var documentFileExts = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".heic": true, ".heif": true, ".webp": true,
	".tif": true, ".tiff": true, ".pdf": true, ".doc": true, ".docx": true, ".xls": true,
	".xlsx": true, ".pages": true,
}

func isDocumentFile(path string) bool {
	return documentFileExts[strings.ToLower(filepath.Ext(path))]
}

// looksLikeExampleID reports ID numbers used as examples in forms and docs: the digits are
// all the same, or count up or down for six digits or more (A1234567, ABCDE1234F is caught by
// the PAN regex's holder-type letter).
func looksLikeExampleID(v []byte) bool {
	d := digitsOnly(v)
	if len(d) == 0 {
		return false
	}
	same, run, best := true, 1, 1
	for i := 1; i < len(d); i++ {
		if d[i] != d[0] {
			same = false
		}
		if diff := int(d[i]) - int(d[i-1]); diff == 1 || diff == -1 {
			run++
		} else {
			run = 1
		}
		if run > best {
			best = run
		}
	}
	return same || best >= 6
}
