package doctext

import (
	"bytes"
	"compress/zlib"
	"encoding/ascii85"
	"errors"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
)

// A small PDF text reader: enough of the format to pull the text of each page, in order,
// from the files people keep (statements, scans with a text layer, exported documents). It
// reads plain and Flate-compressed streams, object streams, page trees with inherited
// resources, and fonts with ToUnicode maps. It does not decrypt, and it skips other filters
// (a scanned page with no text layer gives nothing; photos are step 3).

type pdfObj struct {
	dict   []byte // the object's text (for a stream, its dictionary)
	stream []byte // decoded stream data, or nil
	isStm  bool
}

type pdfFile struct {
	objs     map[int]*pdfObj
	cmaps    map[int]*cmap // ToUnicode maps by font object
	formRuns int
	inflated int64
	trailer  []byte
	// scanLeft bounds the bytes the "stream"/"endstream" keyword searches may scan over the
	// whole parse. Real files charge it only the short distance to each keyword, so it never
	// runs out; a crafted file (many dict-openers with no stream, or streams with no endstream)
	// would otherwise make those searches O(n^2), so once the budget is spent they stop.
	scanLeft int64
}

var (
	reObj         = regexp.MustCompile(`(?s)(\d+)\s+(\d+)\s+obj\b`)
	reRef         = regexp.MustCompile(`^\s*(\d+)\s+(\d+)\s+R`)
	reStreamKw    = regexp.MustCompile(`stream\r?\n`)
	reLength      = regexp.MustCompile(`/Length\s+(\d+)(\s+\d+\s+R)?`)
	reRootRef     = regexp.MustCompile(`/Root\s+(\d+)\s+\d+\s+R`)
	reTypePage    = regexp.MustCompile(`/Type\s*/Page\b`)
	reTypePages   = regexp.MustCompile(`/Type\s*/Pages\b`)
	reRefs        = regexp.MustCompile(`(\d+)\s+\d+\s+R`)
	reFontRef     = regexp.MustCompile(`/([^\s/<>\[\]()]+)\s+(\d+)\s+\d+\s+R`)
	reCodespace   = regexp.MustCompile(`begincodespacerange\s*<([0-9A-Fa-f]+)>`)
	reBfchar      = regexp.MustCompile(`(?s)beginbfchar(.*?)endbfchar`)
	reBfcharPair  = regexp.MustCompile(`<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]*)>`)
	reBfrange     = regexp.MustCompile(`(?s)beginbfrange(.*?)endbfrange`)
	reBfrangeItem = regexp.MustCompile(`<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(<[0-9A-Fa-f]*>|\[[^\]]*\])`)
	reHexItem     = regexp.MustCompile(`<([0-9A-Fa-f]*)>`)
	reObjN        = regexp.MustCompile(`/N\s+(\d+)`)
	reObjFirst    = regexp.MustCompile(`/First\s+(\d+)`)
)

// streamKwInWindow finds the first "stream" keyword in window, but only when the object could
// hold one: body (the bytes up to the next "n g obj") must open a dictionary. The search is
// charged to the parse budget (by the distance actually scanned) and is capped at the budget
// left, so a file full of dict-openers with no stream can't make it O(n^2).
func (pf *pdfFile) streamKwInWindow(body, window []byte) []int {
	if !bytes.Contains(body, []byte("<<")) {
		return nil
	}
	if int64(len(window)) > pf.scanLeft {
		if pf.scanLeft <= 0 {
			return nil
		}
		window = window[:pf.scanLeft]
	}
	m := reStreamKw.FindIndex(window)
	if m != nil {
		pf.scanLeft -= int64(m[1]) // only the bytes up to the keyword were scanned
	} else {
		pf.scanLeft -= int64(len(window))
	}
	return m
}

func extractPDF(raw []byte) (Doc, error) {
	if !bytes.HasPrefix(bytes.TrimLeft(raw[:min(len(raw), 1024)], "\x00\r\n\t "), []byte("%PDF")) {
		return Doc{}, errors.New("doctext: not a PDF")
	}
	if bytes.Contains(raw, []byte("/Encrypt")) {
		return Doc{}, ErrEncrypted
	}
	pf := &pdfFile{objs: map[int]*pdfObj{}, cmaps: map[int]*cmap{}}
	pf.parse(raw)
	pf.expandObjectStreams()
	doc := Doc{Unit: Page}
	budget := newBudget()
	for i, page := range pf.pages() {
		for _, line := range pf.pageText(page) {
			var more bool
			if doc.Lines, more = budget.add(doc.Lines, i+1, line); !more {
				return doc, nil
			}
		}
	}
	return doc, nil
}

// parse finds every "n g obj ... endobj" in the file (a later copy of an object, from an
// incremental update, replaces an earlier one). A stream with a direct /Length is skipped
// whole, so bytes inside it that look like "n g obj" are not taken for an object.
func (pf *pdfFile) parse(raw []byte) {
	pos := 0
	pf.scanLeft = int64(len(raw))*8 + 1<<20 // ample for any real PDF; bounds pathological ones
	for pos < len(raw) {
		loc := reObj.FindSubmatchIndex(raw[pos:])
		if loc == nil {
			break
		}
		num, _ := strconv.Atoi(string(raw[pos+loc[2] : pos+loc[3]]))
		start := pos + loc[1]
		next := len(raw)
		if n := reObj.FindIndex(raw[start:]); n != nil {
			next = start + n[0]
		}
		body := raw[start:next]
		end := next
		obj := &pdfObj{dict: body}
		// streamWindow bounds the search for a "stream" keyword to the object's dictionary plus a
		// little slack, so parsing stays linear: without it FindIndex scans to EOF for every
		// object, which is O(n^2) on a file packed with "n g obj" tokens and no streams. Only an
		// object that opens a dictionary ("<<" before the next object) can carry a stream, so the
		// search is skipped entirely for the stream-less tokens of a pathological file.
		streamWindow := next + 1<<20
		if streamWindow > len(raw) {
			streamWindow = len(raw)
		}
		if j := bytes.Index(body, []byte("endobj")); j >= 0 && !bytes.Contains(body[:j], []byte("stream")) {
			obj.dict = body[:j]
		} else if m := pf.streamKwInWindow(body, raw[start:streamWindow]); m != nil &&
			bytes.Contains(raw[start:start+m[0]], []byte("<<")) && !bytes.Contains(raw[start:start+m[0]], []byte("endobj")) {
			dict := raw[start : start+m[0]]
			dataStart := start + m[1]
			var data []byte
			if lm := reLength.FindSubmatch(dict); lm != nil && len(lm[2]) == 0 {
				if n, err := strconv.Atoi(string(lm[1])); err == nil && n >= 0 && dataStart+n <= len(raw) {
					data = raw[dataStart : dataStart+n]
					end = dataStart + n
				}
			}
			if data == nil {
				// With no /Length the data runs to "endstream". Search a bounded window (up to
				// the next object, or the stream window when the keyword itself landed past it),
				// charged to the parse budget, so a crafted run of "<< >> stream" objects with no
				// endstream stays linear instead of scanning to EOF each time.
				esEnd := next
				if dataStart > esEnd {
					esEnd = streamWindow
				}
				esWin := raw[dataStart:esEnd]
				if int64(len(esWin)) > pf.scanLeft {
					if pf.scanLeft < 0 {
						pf.scanLeft = 0
					}
					esWin = esWin[:pf.scanLeft]
				}
				if k := bytes.Index(esWin, []byte("endstream")); k >= 0 {
					pf.scanLeft -= int64(k)
					data = bytes.TrimRight(raw[dataStart:dataStart+k], "\r\n")
					end = dataStart + k
				} else {
					pf.scanLeft -= int64(len(esWin))
					data = raw[dataStart:esEnd]
				}
			}
			obj.dict = dict
			obj.isStm = true
			obj.stream = pf.decode(dict, data)
		}
		pf.objs[num] = obj
		if end <= pos {
			end = pos + loc[1]
		}
		pos = end
	}
	if t := bytes.LastIndex(raw, []byte("trailer")); t >= 0 {
		pf.trailer = raw[t:]
	}
}

// decode applies the stream's filters. Flate, ASCII85 and ASCIIHex are supported, alone or
// chained; a stream with any other filter (images, LZW, encryption) gives nil.
func (pf *pdfFile) decode(dict, data []byte) []byte {
	fv := value(dict, "Filter")
	if fv == nil {
		return data
	}
	names := reName.FindAll(fv, -1)
	if len(names) == 0 || len(names) > 4 {
		return nil
	}
	for _, n := range names {
		var out []byte
		switch string(n) {
		case "/FlateDecode", "/Fl":
			left := MaxInflateBytes - pf.inflated
			if left <= 0 {
				return nil
			}
			zr, err := zlib.NewReader(bytes.NewReader(data))
			if err != nil {
				return nil
			}
			out, _ = io.ReadAll(io.LimitReader(zr, left)) // keep what inflated before any error
			pf.inflated += int64(len(out))
		case "/ASCII85Decode", "/A85":
			d := bytes.TrimSpace(data)
			d = bytes.TrimPrefix(d, []byte("<~"))
			if k := bytes.Index(d, []byte("~>")); k >= 0 {
				d = d[:k]
			}
			out = make([]byte, len(d))
			k, _, err := ascii85.Decode(out, d, true)
			if err != nil {
				return nil
			}
			out = out[:k]
		case "/ASCIIHexDecode", "/AHx":
			if k := bytes.IndexByte(data, '>'); k >= 0 {
				data = data[:k]
			}
			out = pdfString(append(append([]byte{'<'}, data...), '>'))
		default:
			return nil
		}
		data = out
	}
	return data
}

var reName = regexp.MustCompile(`/[A-Za-z0-9]+`)

// expandObjectStreams adds the objects packed inside /Type /ObjStm streams.
func (pf *pdfFile) expandObjectStreams() {
	reN, reFirst := reObjN, reObjFirst
	for _, o := range pf.objs {
		if !o.isStm || o.stream == nil || !bytes.Contains(o.dict, []byte("/ObjStm")) {
			continue
		}
		nm, fm := reN.FindSubmatch(o.dict), reFirst.FindSubmatch(o.dict)
		if nm == nil || fm == nil {
			continue
		}
		n, _ := strconv.Atoi(string(nm[1]))
		first, _ := strconv.Atoi(string(fm[1]))
		if first > len(o.stream) || n <= 0 || n > 100000 {
			continue
		}
		fields := strings.Fields(string(o.stream[:first]))
		type entry struct{ num, off int }
		var entries []entry
		for i := 0; i+1 < len(fields) && len(entries) < n; i += 2 {
			num, e1 := strconv.Atoi(fields[i])
			off, e2 := strconv.Atoi(fields[i+1])
			if e1 != nil || e2 != nil {
				break
			}
			entries = append(entries, entry{num, off})
		}
		for i, e := range entries {
			s := first + e.off
			end := len(o.stream)
			if i+1 < len(entries) {
				end = first + entries[i+1].off
			}
			if s < 0 || s > end || end > len(o.stream) {
				continue
			}
			if _, exists := pf.objs[e.num]; !exists {
				pf.objs[e.num] = &pdfObj{dict: o.stream[s:end]}
			}
		}
	}
}

// ref reads an "n g R" reference at the start of b.
func ref(b []byte) (int, bool) {
	m := reRef.FindSubmatch(b)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(string(m[1]))
	return n, err == nil
}

// value returns the raw value after /key in dict: a dictionary, an array, a reference or a
// plain token.
func value(dict []byte, key string) []byte {
	re := keyPattern(key)
	for _, loc := range re.FindAllIndex(dict, -1) {
		// skip keys inside nested dictionaries: only accept a key at depth 1
		if depthAt(dict, loc[0]) != 1 {
			continue
		}
		rest := bytes.TrimLeft(dict[loc[0]+1+len(key):], " \t\r\n")
		switch {
		case bytes.HasPrefix(rest, []byte("<<")):
			return rest[:matchDelims(rest, "<<", ">>")]
		case bytes.HasPrefix(rest, []byte("[")):
			return rest[:matchDelims(rest, "[", "]")]
		}
		if m := reRef.Find(rest); m != nil {
			return m
		}
		skip := 0
		if bytes.HasPrefix(rest, []byte("/")) {
			skip = 1 // a name value: /FlateDecode
		}
		end := bytes.IndexAny(rest[skip:], " \t\r\n/>[]")
		if end >= 0 {
			end += skip
		}
		if end < 0 {
			end = len(rest)
		}
		return rest[:end]
	}
	return nil
}

var keyPatterns sync.Map // key -> *regexp.Regexp

func keyPattern(key string) *regexp.Regexp {
	if re, ok := keyPatterns.Load(key); ok {
		return re.(*regexp.Regexp)
	}
	re := regexp.MustCompile(`/` + regexp.QuoteMeta(key) + `(?:[\s/\[<(]|$)`)
	keyPatterns.Store(key, re)
	return re
}

// depthAt is the dictionary depth at byte i (1 inside the outer << >>).
func depthAt(b []byte, i int) int {
	d := 0
	for j := 0; j < i && j+1 < len(b); j++ {
		switch {
		case b[j] == '<' && b[j+1] == '<':
			d++
			j++
		case b[j] == '>' && b[j+1] == '>':
			d--
			j++
		}
	}
	return d
}

func matchDelims(b []byte, open, close string) int {
	d := 0
	for i := 0; i < len(b); {
		switch {
		case bytes.HasPrefix(b[i:], []byte(open)):
			d++
			i += len(open)
		case bytes.HasPrefix(b[i:], []byte(close)):
			d--
			i += len(close)
			if d == 0 {
				return i
			}
		default:
			i++
		}
	}
	return len(b)
}

// resolve follows a reference to its object's dictionary text; other values come back as is.
func (pf *pdfFile) resolve(v []byte) []byte {
	for i := 0; i < 8; i++ {
		n, ok := ref(v)
		if !ok {
			return v
		}
		o := pf.objs[n]
		if o == nil {
			return nil
		}
		v = bytes.TrimSpace(o.dict)
	}
	return v
}

// pages returns the page objects in reading order: from the page tree when there is one,
// otherwise every /Type /Page object by number.
func (pf *pdfFile) pages() []int {
	var out []int
	seen := map[int]bool{}
	var walk func(n, depth int)
	walk = func(n, depth int) {
		o := pf.objs[n]
		if o == nil || seen[n] || depth > 64 {
			return
		}
		seen[n] = true
		if reTypePages.Match(o.dict) {
			kids := pf.resolve(value(o.dict, "Kids"))
			for _, m := range reRefs.FindAllSubmatch(kids, -1) {
				k, _ := strconv.Atoi(string(m[1]))
				walk(k, depth+1)
			}
			return
		}
		if reTypePage.Match(o.dict) {
			out = append(out, n)
		}
	}
	if root := pf.rootPages(); root > 0 {
		walk(root, 0)
	}
	if len(out) == 0 {
		for n, o := range pf.objs {
			if reTypePage.Match(o.dict) {
				out = append(out, n)
			}
		}
		sort.Ints(out)
	}
	return out
}

func (pf *pdfFile) rootPages() int {
	var rootNum int
	if m := reRootRef.FindSubmatch(pf.trailer); m != nil {
		rootNum, _ = strconv.Atoi(string(m[1]))
	} else {
		for _, o := range pf.objs { // a cross-reference stream carries /Root
			if bytes.Contains(o.dict, []byte("/XRef")) {
				if m := reRootRef.FindSubmatch(o.dict); m != nil {
					rootNum, _ = strconv.Atoi(string(m[1]))
				}
			}
		}
	}
	if o := pf.objs[rootNum]; o != nil {
		if n, ok := ref(value(o.dict, "Pages")); ok {
			return n
		}
	}
	return 0
}

// pageText returns the page's text lines.
func (pf *pdfFile) pageText(page int) []string {
	o := pf.objs[page]
	var content []byte
	contents := value(o.dict, "Contents")
	if bytes.HasPrefix(contents, []byte("[")) {
		for _, m := range reRefs.FindAllSubmatch(contents, -1) {
			n, _ := strconv.Atoi(string(m[1]))
			if c := pf.objs[n]; c != nil {
				content = append(append(content, c.stream...), '\n')
			}
		}
	} else if n, ok := ref(contents); ok {
		if c := pf.objs[n]; c != nil {
			content = c.stream
		}
	}
	return pf.run(content, pf.resources(page), 0, map[int]bool{})
}

// Limits on form objects (content drawn with "Do": stamps, headers, tables).
const (
	maxFormDepth = 5
	maxFormRuns  = 10000 // per document
)

// run reads a content stream with its resources, following form objects it draws.
func (pf *pdfFile) run(content, res []byte, depth int, seen map[int]bool) []string {
	xobjects := map[string]int{}
	for _, m := range reFontRef.FindAllSubmatch(pf.resolve(value(res, "XObject")), -1) {
		n, _ := strconv.Atoi(string(m[2]))
		xobjects[string(m[1])] = n
	}
	do := func(name string) []string {
		n, ok := xobjects[name]
		if !ok || depth >= maxFormDepth || seen[n] || pf.formRuns >= maxFormRuns {
			return nil
		}
		o := pf.objs[n]
		if o == nil || !o.isStm || !bytes.Contains(o.dict, []byte("/Form")) {
			return nil // an image
		}
		pf.formRuns++
		seen[n] = true
		defer delete(seen, n)
		formRes := pf.resolve(value(o.dict, "Resources"))
		if formRes == nil {
			formRes = res
		}
		return pf.run(o.stream, formRes, depth+1, seen)
	}
	return runContent(content, pf.fontsIn(res), do)
}

// resources returns the page's resource dictionary, inherited from a parent page-tree node
// when the page has none.
func (pf *pdfFile) resources(page int) []byte {
	n := page
	for depth := 0; depth < 32; depth++ {
		o := pf.objs[n]
		if o == nil {
			return nil
		}
		if res := pf.resolve(value(o.dict, "Resources")); res != nil {
			return res
		}
		parent, ok := ref(value(o.dict, "Parent"))
		if !ok {
			return nil
		}
		n = parent
	}
	return nil
}

// fontsIn maps the font names of a resource dictionary to their ToUnicode maps (nil for none).
func (pf *pdfFile) fontsIn(res []byte) map[string]*cmap {
	out := map[string]*cmap{}
	for _, m := range reFontRef.FindAllSubmatch(pf.resolve(value(res, "Font")), -1) {
		fn, _ := strconv.Atoi(string(m[2]))
		out[string(m[1])] = pf.toUnicode(fn)
	}
	return out
}

func (pf *pdfFile) toUnicode(fontNum int) *cmap {
	if c, ok := pf.cmaps[fontNum]; ok {
		return c
	}
	c := pf.readToUnicode(fontNum)
	pf.cmaps[fontNum] = c
	return c
}

func (pf *pdfFile) readToUnicode(fontNum int) *cmap {
	f := pf.objs[fontNum]
	if f == nil {
		return nil
	}
	n, ok := ref(value(f.dict, "ToUnicode"))
	if !ok {
		if bytes.Contains(f.dict, []byte("/Identity-H")) {
			return &cmap{width: 2, m: map[uint32]string{}} // two-byte codes, no map: text can't be read
		}
		return nil
	}
	s := pf.objs[n]
	if s == nil || s.stream == nil {
		return nil
	}
	return parseCMap(s.stream)
}

// cmap maps character codes of a fixed byte width to text.
type cmap struct {
	width int
	m     map[uint32]string
}

// maxCMapEntries caps the total character codes one ToUnicode map keeps, so a crafted CMap
// (many or wide bfrange/bfchar sections) can't grow the map without bound.
const maxCMapEntries = 1 << 20

func parseCMap(b []byte) *cmap {
	c := &cmap{width: 1, m: map[uint32]string{}}
	if m := reCodespace.FindSubmatch(b); m != nil {
		c.width = len(m[1]) / 2
	}
	hexVal := func(h []byte) (uint32, bool) {
		v, err := strconv.ParseUint(string(h), 16, 32)
		return uint32(v), err == nil
	}
	for _, sec := range reBfchar.FindAllSubmatch(b, -1) {
		for _, p := range reBfcharPair.FindAllSubmatch(sec[1], -1) {
			if len(c.m) >= maxCMapEntries {
				return c
			}
			if code, ok := hexVal(p[1]); ok {
				c.m[code] = utf16Hex(p[2])
			}
		}
	}
	for _, sec := range reBfrange.FindAllSubmatch(b, -1) {
		for _, p := range reBfrangeItem.FindAllSubmatch(sec[1], -1) {
			lo, ok1 := hexVal(p[1])
			hi, ok2 := hexVal(p[2])
			if !ok1 || !ok2 || hi < lo || hi-lo > 65535 {
				continue
			}
			if p[3][0] == '[' {
				items := reHexItem.FindAllSubmatch(p[3], -1)
				for i, it := range items {
					if lo+uint32(i) > hi || len(c.m) >= maxCMapEntries {
						break
					}
					c.m[lo+uint32(i)] = utf16Hex(it[1])
				}
				continue
			}
			dst := []rune(utf16Hex(p[3][1 : len(p[3])-1]))
			if len(dst) == 0 {
				continue
			}
			// Count with a wider type and index from 0: code itself is uint32 and would wrap
			// (0xFFFFFFFF+1 == 0) when hi is near the top of the range, spinning forever.
			for i := uint64(0); i <= uint64(hi)-uint64(lo); i++ {
				if len(c.m) >= maxCMapEntries {
					return c
				}
				d := append([]rune{}, dst...)
				d[len(d)-1] += rune(i)
				c.m[lo+uint32(i)] = string(d)
			}
		}
	}
	return c
}

func utf16Hex(h []byte) string {
	var units []uint16
	for i := 0; i+4 <= len(h); i += 4 {
		v, err := strconv.ParseUint(string(h[i:i+4]), 16, 16)
		if err != nil {
			return ""
		}
		units = append(units, uint16(v))
	}
	if len(h) == 2 { // a one-byte destination
		v, _ := strconv.ParseUint(string(h), 16, 8)
		return string(rune(v))
	}
	return string(utf16.Decode(units))
}

func (c *cmap) decode(s []byte) string {
	if c == nil {
		var b strings.Builder
		for _, x := range s {
			if x >= 32 && x < 127 {
				b.WriteByte(x)
			} else if x >= 160 {
				b.WriteRune(rune(x)) // Latin-1 / WinAnsi letters
			} else {
				b.WriteByte(' ')
			}
		}
		return b.String()
	}
	var b strings.Builder
	for i := 0; i+c.width <= len(s); i += c.width {
		var code uint32
		for j := 0; j < c.width; j++ {
			code = code<<8 | uint32(s[i+j])
		}
		if t, ok := c.m[code]; ok {
			b.WriteString(t)
		}
	}
	return b.String()
}
