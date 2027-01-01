package secrets

import (
	"regexp"
	"strings"
)

// Passport pages in photos. Text recognition reads the two machine-readable lines at the
// bottom of a passport page imperfectly: the runs of '<' fillers come back as 'K', '«', 'く'
// or with spaces, digits as letters (O for 0), the count of fillers is off by one or two, or
// the first line is split in two where the fillers begin. mrzCandidates repairs such lines so
// the passport-mrz rule can check them; its check digits still decide, so a repair can't make
// a passport number out of text that isn't one.

var (
	mrzLine1 = regexp.MustCompile(`^P[A-Z<][A-Z<]{3}[A-Z<]{39}$`)
	// A run of filler look-alikes, three or more long.
	fillerRun = regexp.MustCompile(`[<KkCc«‹〈く(]{3,}`)
	fillers   = regexp.MustCompile(`<+`)
)

var mrzLookAlike = strings.NewReplacer("«", "<<", "‹", "<", "〈", "<", "く", "<", " ", "", "\t", "")

// repairMRZ returns a line cleaned up as a machine-readable line of length 44, or "".
// Any symbol is taken for a filler ('<' comes back as {, €, ≤ and the like) and Ø for 0.
func repairMRZ(s string) string {
	s = mrzLookAlike.Replace(strings.ToUpper(strings.TrimSpace(s)))
	s = strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '<':
			return r
		case r == 'Ø':
			return '0'
		default:
			return '<'
		}
	}, s)
	s = fillerRun.ReplaceAllStringFunc(s, func(r string) string { return strings.Repeat("<", len([]rune(r))) })
	if len(s) < 28 || len(s) > 52 { // fillers often come back short
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '<') {
			return ""
		}
	}
	if len(s) == 44 {
		return s
	}
	// Fix the length in the last run of fillers, where a miscount happens.
	locs := fillers.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return ""
	}
	last := locs[len(locs)-1]
	n := (last[1] - last[0]) + (44 - len(s))
	if n < 1 {
		return ""
	}
	return s[:last[0]] + strings.Repeat("<", n) + s[last[1]:]
}

// digitLike turns letters that recognition confuses with digits into digits.
var digitLike = strings.NewReplacer("O", "0", "Q", "0", "D", "0", "I", "1", "L", "1", "Z", "2", "S", "5", "B", "8", "G", "6")

// repairMRZLine2 also fixes the places in the second line that hold only digits: the check
// digits and the dates of birth and expiry.
func repairMRZLine2(s string) string {
	s = repairMRZ(s)
	if s == "" {
		return ""
	}
	b := []byte(s)
	for _, span := range [][2]int{{9, 10}, {13, 20}, {21, 28}, {43, 44}} {
		copy(b[span[0]:span[1]], digitLike.Replace(string(b[span[0]:span[1]])))
	}
	return fixDocNumber(string(b))
}

// docNumberLike lists what recognition may have read in place of each character of a
// passport number; the number's check digit picks the one that fits.
var docNumberLike = map[byte]string{
	'0': "OQD", 'O': "0QD", 'Q': "O0", 'D': "0O", '1': "I", 'I': "1", '2': "Z", 'Z': "2",
	'5': "S", 'S': "5", '8': "B", 'B': "8", '6': "G", 'G': "6",
}

// fixDocNumber tries the look-alikes of the passport number's characters until its check
// digit (position 9) fits, changing at most two characters; the line is returned unchanged
// when none fits.
func fixDocNumber(l2 string) string {
	if len(l2) != 44 || mrzCheck([]byte(l2[0:9]), l2[9]) {
		return l2
	}
	b := []byte(l2)
	try := func() bool { return mrzCheck(b[0:9], b[9]) }
	for i := 0; i < 9; i++ {
		orig := b[i]
		for _, c := range []byte(docNumberLike[orig]) {
			b[i] = c
			if try() {
				return string(b)
			}
			for j := i + 1; j < 9; j++ {
				o2 := b[j]
				for _, c2 := range []byte(docNumberLike[o2]) {
					b[j] = c2
					if try() {
						return string(b)
					}
				}
				b[j] = o2
			}
		}
		b[i] = orig
	}
	return l2
}

// mrzCandidates returns repaired pairs of machine-readable lines found in picture text, as
// extra lines to run the rules on (the original lines stay as they are).
func mrzCandidates(lines []string) []string {
	var out []string
	for i := 0; i < len(lines); i++ {
		if !strings.HasPrefix(strings.TrimSpace(strings.ToUpper(lines[i])), "P") {
			continue
		}
		// The first line, maybe split in two where its fillers begin.
		l1, next := repairMRZ(lines[i]), i+1
		if (l1 == "" || !mrzLine1.MatchString(l1)) && i+1 < len(lines) {
			l1, next = repairMRZ(lines[i]+lines[i+1]), i+2
		}
		if l1 == "" || !mrzLine1.MatchString(l1) || next >= len(lines) {
			continue
		}
		l2 := repairMRZLine2(lines[next])
		if l2 == "" && next+1 < len(lines) {
			l2 = repairMRZLine2(lines[next] + lines[next+1])
		}
		if l2 != "" {
			out = append(out, l1, l2)
		}
	}
	return out
}
