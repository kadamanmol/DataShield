package doctext

import (
	"bytes"
	"strconv"
	"strings"
)

// runContent reads a page content stream and returns its text, one line per text line:
// a new line starts at T*, ', ", a Td/TD that moves down, a Tm that changes the line, and
// at the end of each text object. A large gap inside a TJ array becomes a space. do returns
// the lines of a form object drawn with "Do" (nil for an image).
func runContent(b []byte, fonts map[string]*cmap, do func(name string) []string) []string {
	var lines []string
	var cur strings.Builder
	var font *cmap
	var stack [][]byte // operands since the last operator, as raw tokens
	newline := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			lines = append(lines, s)
		}
		cur.Reset()
	}
	show := func(tok []byte) {
		cur.WriteString(font.decode(pdfString(tok)))
	}
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case isSpace(c):
			i++
		case c == '%':
			for i < len(b) && b[i] != '\n' && b[i] != '\r' {
				i++
			}
		case c == '(':
			end := literalEnd(b, i)
			stack = append(stack, b[i:end])
			i = end
		case c == '<' && i+1 < len(b) && b[i+1] == '<':
			end := i + matchDelims(b[i:], "<<", ">>")
			stack = append(stack, b[i:end])
			i = end
		case c == '<':
			end := bytes.IndexByte(b[i:], '>')
			if end < 0 {
				return finish(lines, &cur)
			}
			stack = append(stack, b[i:i+end+1])
			i += end + 1
		case c == '[':
			end := i + arrayEnd(b[i:])
			stack = append(stack, b[i:end])
			i = end
		case c == '/':
			j := i + 1
			for j < len(b) && !isSpace(b[j]) && !isDelim(b[j]) {
				j++
			}
			stack = append(stack, b[i:j])
			i = j
		default:
			j := i
			for j < len(b) && !isSpace(b[j]) && !isDelim(b[j]) {
				j++
			}
			if j == i {
				i++
				continue
			}
			tok := b[i:j]
			i = j
			if isNumber(tok) {
				stack = append(stack, tok)
				continue
			}
			switch string(tok) {
			case "BI": // inline image: skip its data up to EI
				if k := bytes.Index(b[i:], []byte("EI")); k >= 0 {
					i += k + 2
				} else {
					i = len(b)
				}
			case "Tf":
				if len(stack) >= 2 {
					font = fonts[strings.TrimPrefix(string(stack[len(stack)-2]), "/")]
				}
			case "Tj":
				if len(stack) >= 1 {
					show(stack[len(stack)-1])
				}
			case "'", "\"":
				newline()
				if len(stack) >= 1 {
					show(stack[len(stack)-1])
				}
			case "TJ":
				if len(stack) >= 1 {
					showArray(stack[len(stack)-1], &cur, font)
				}
			case "T*", "ET":
				newline()
			case "Td", "TD":
				if len(stack) >= 2 {
					if ty, err := strconv.ParseFloat(string(stack[len(stack)-1]), 64); err == nil && ty != 0 {
						newline()
					} else if tx, err := strconv.ParseFloat(string(stack[len(stack)-2]), 64); err == nil && tx > 0 {
						cur.WriteByte(' ')
					}
				}
			case "Tm":
				newline()
			case "Do":
				if len(stack) >= 1 && do != nil {
					newline()
					lines = append(lines, do(strings.TrimPrefix(string(stack[len(stack)-1]), "/"))...)
				}
			}
			stack = stack[:0]
		}
	}
	return finish(lines, &cur)
}

func finish(lines []string, cur *strings.Builder) []string {
	if s := strings.TrimSpace(cur.String()); s != "" {
		lines = append(lines, s)
	}
	return lines
}

func showArray(arr []byte, cur *strings.Builder, font *cmap) {
	inner := arr[1 : len(arr)-1]
	for i := 0; i < len(inner); {
		c := inner[i]
		switch {
		case c == '(':
			end := literalEnd(inner, i)
			cur.WriteString(font.decode(pdfString(inner[i:end])))
			i = end
		case c == '<':
			end := bytes.IndexByte(inner[i:], '>')
			if end < 0 {
				return
			}
			cur.WriteString(font.decode(pdfString(inner[i : i+end+1])))
			i += end + 1
		case c == '-' || c == '.' || (c >= '0' && c <= '9'):
			j := i + 1
			for j < len(inner) && (inner[j] == '.' || (inner[j] >= '0' && inner[j] <= '9')) {
				j++
			}
			if v, err := strconv.ParseFloat(string(inner[i:j]), 64); err == nil && v < -200 {
				cur.WriteByte(' ') // a wide gap between words
			}
			i = j
		default:
			i++
		}
	}
}

// pdfString decodes a literal "(...)" or hex "<...>" string to its bytes.
func pdfString(tok []byte) []byte {
	if len(tok) < 2 {
		return nil
	}
	if tok[0] == '<' {
		h := make([]byte, 0, len(tok))
		for _, c := range tok[1 : len(tok)-1] {
			if isHex(c) {
				h = append(h, c)
			}
		}
		if len(h)%2 == 1 {
			h = append(h, '0')
		}
		out := make([]byte, len(h)/2)
		for i := range out {
			v, _ := strconv.ParseUint(string(h[2*i:2*i+2]), 16, 8)
			out[i] = byte(v)
		}
		return out
	}
	s := tok[1 : len(tok)-1]
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out = append(out, s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'b', 'f':
			out = append(out, ' ')
		case '\r', '\n':
			// line continuation
		default:
			if s[i] >= '0' && s[i] <= '7' {
				v, n := 0, 0
				for n < 3 && i < len(s) && s[i] >= '0' && s[i] <= '7' {
					v = v*8 + int(s[i]-'0')
					i++
					n++
				}
				i--
				out = append(out, byte(v))
			} else {
				out = append(out, s[i])
			}
		}
	}
	return out
}

// literalEnd returns the index after the ")" that closes the literal string at i.
func literalEnd(b []byte, i int) int {
	depth := 0
	for j := i; j < len(b); j++ {
		switch b[j] {
		case '\\':
			j++
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return j + 1
			}
		}
	}
	return len(b)
}

// arrayEnd returns the length of the array at the start of b, skipping strings inside it.
func arrayEnd(b []byte) int {
	depth := 0
	for j := 0; j < len(b); j++ {
		switch b[j] {
		case '(':
			j = literalEnd(b, j) - 1
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return j + 1
			}
		}
	}
	return len(b)
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\f' || c == 0
}
func isDelim(c byte) bool { return strings.IndexByte("()<>[]{}/%", c) >= 0 }
func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isNumber(t []byte) bool {
	if len(t) == 0 {
		return false
	}
	for i, c := range t {
		if !(c >= '0' && c <= '9' || c == '.' || (i == 0 && (c == '-' || c == '+'))) {
			return false
		}
	}
	return true
}
