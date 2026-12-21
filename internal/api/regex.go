package api

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Presidio compiles patterns with Python's regex module, which is Unicode aware.
// Go's \w, \d, \s and \b know only ASCII. This file translates the first three
// to Unicode classes and matches \b and \B with its own matcher, so that a
// pattern never matches less here than in Presidio.

const (
	maxRegexBytes = 2000
	maxProgram    = 10000 // compiled instructions of one pattern
	// maxTranslated limits the work of parsing: a \W inside a class becomes
	// about 10 kB of ranges.
	maxTranslated = 100_000
)

// wordTables make up Python's \w. Go's class syntax has no
// Alphabetic property, so Other_Alphabetic and Join_Control are spelled out.
var wordTables = []*unicode.RangeTable{
	unicode.L, unicode.M, unicode.Nd, unicode.Nl, unicode.Pc,
	unicode.Other_Alphabetic, unicode.Join_Control,
	newerWord,
}

func isWordRune(r rune) bool { return unicode.In(r, wordTables...) }

const spaceClass = `\t-\r\x85\p{Z}`

func isDigit(r rune) bool { return unicode.In(r, unicode.Nd, newerDigit) }

var (
	digitClass = sync.OnceValue(func() string {
		return `\p{Nd}` + ranges(func(r rune) bool { return unicode.Is(newerDigit, r) })
	})
	notDigitClass = sync.OnceValue(func() string { return ranges(func(r rune) bool { return !isDigit(r) }) })
)

var wordClass = sync.OnceValue(func() string {
	return `\p{L}\p{M}\p{Nd}\p{Nl}\p{Pc}` + ranges(func(r rune) bool {
		return isWordRune(r) && !unicode.In(r, unicode.L, unicode.M, unicode.Nd, unicode.Nl, unicode.Pc)
	})
})

// Go cannot nest a negated class in a class, so \W and \S inside one need the
// complement spelled out.
var (
	notWordClass  = sync.OnceValue(func() string { return ranges(func(r rune) bool { return !isWordRune(r) }) })
	notSpaceClass = sync.OnceValue(func() string {
		return ranges(func(r rune) bool { return !unicode.Is(unicode.White_Space, r) })
	})
)

// ranges writes the runes that in accepts as items of a character class.
func ranges(in func(rune) bool) string {
	var b strings.Builder
	lo := rune(-1)
	for r := rune(0); r <= unicode.MaxRune+1; r++ {
		switch ok := r <= unicode.MaxRune && in(r); {
		case ok && lo < 0:
			lo = r
		case !ok && lo >= 0:
			fmt.Fprintf(&b, `\x{%x}-\x{%x}`, lo, r-1)
			lo = -1
		}
	}
	return b.String()
}

var (
	countFromZero = regexp.MustCompile(`^\{,\d*\}`)
	groupName     = regexp.MustCompile(`^\(\?P?<\w+>`)
	groupFlags    = regexp.MustCompile(`^\(\?([a-zA-Z]*)(-[a-zA-Z]*)?([:)])`)
	property      = regexp.MustCompile(`^\\([pP])(?:\{(\^?)(\w+)\}|(\w))`)
	hexEscape     = regexp.MustCompile(`^\\x(?:\{([0-9a-fA-F]+)\}|([0-9a-fA-F]{2}))`)
)

// Ignoring case, Python matches i with İ and I with ı; Go does neither. These
// are Python's matches for each of the four letters outside a class.
var turkish = map[rune]string{
	'i': `[iİ]`, 'I': `[Iı]`, 'İ': `(?-i:[iİ])`, 'ı': `(?-i:[Iı])`,
}

// translation is the state of one rewrite of a Python pattern for Go.
type translation struct {
	out        []byte
	fold       bool   // IGNORECASE is on
	groups     []bool // fold outside each open group
	inClass    bool
	class      int  // where the open class begins in out
	body       int  // where its items begin
	first      bool // at the first item of a class, where ']' is a literal
	afterClass bool // the last class item was \w or similar: a '-' is literal
}

// translate rewrites the Python constructs that Go reads differently.
func translate(p string) (string, error) {
	t := &translation{fold: true}
	for i := 0; i < len(p); {
		if len(t.out) > maxTranslated {
			return "", errors.New("the pattern is too large")
		}
		n, err := t.token(p[i:])
		if err != nil {
			return "", err
		}
		i += n
	}
	return string(t.out), nil
}

func (t *translation) emit(s ...string) {
	for _, x := range s {
		t.out = append(t.out, x...)
	}
}

// literal writes one letter that the pattern names, as written or escaped.
func (t *translation) literal(r rune, written string) {
	if repl, ok := turkish[r]; ok && t.fold && !t.inClass {
		t.emit(repl)
		return
	}
	t.emit(written)
}

// token rewrites the construct at the start of p and returns its length.
func (t *translation) token(p string) (int, error) {
	r, size := utf8.DecodeRuneInString(p)
	wasFirst, wasClass := t.first, t.afterClass
	t.first, t.afterClass = false, false
	switch {
	case r == '\\' && len(p) > 1:
		return t.escape(p)
	case t.inClass:
		switch {
		case r == ']' && !wasFirst:
			return size, t.closeClass()
		case r == '[' && strings.HasPrefix(p, "[:"):
			return 0, errors.New("POSIX classes like [[:alpha:]] are not supported")
		case r == '-' && (wasFirst || wasClass || strings.HasPrefix(p, "-]") || startsWithClassEscape(p[1:])):
			t.emit(`\-`)
			return 1, nil
		}
	case r == '[':
		t.inClass, t.first, t.class = true, true, len(t.out)
		n := 1
		t.emit("[")
		if strings.HasPrefix(p, "[^") {
			t.emit("^")
			n = 2
		}
		t.body = len(t.out)
		return n, nil
	case r == '(':
		return t.group(p), nil
	case r == ')':
		if len(t.groups) > 0 {
			t.fold, t.groups = t.groups[len(t.groups)-1], t.groups[:len(t.groups)-1]
		}
	case r == '{':
		// Python reads {,n} as {0,n} and {,} as {0,}; Go reads both as text.
		if countFromZero.MatchString(p) {
			t.emit("{0")
			return 1, nil
		}
	}
	t.literal(r, p[:size])
	return size, nil
}

// group writes the opening of a group and follows the i flag.
func (t *translation) group(p string) int {
	if m := groupFlags.FindStringSubmatch(p); m != nil {
		if m[3] == ":" {
			t.groups = append(t.groups, t.fold)
		}
		if strings.Contains(m[1], "i") {
			t.fold = true
		}
		if strings.Contains(m[2], "i") {
			t.fold = false
		}
		t.emit(m[0])
		return len(m[0])
	}
	t.groups = append(t.groups, t.fold)
	open := groupName.FindString(p) // its letters are not part of the pattern
	if open == "" {
		open = "("
	}
	t.emit(open)
	return len(open)
}

// escape rewrites the backslash sequence at the start of p.
func (t *translation) escape(p string) (int, error) {
	e := p[1]
	switch e {
	case 'w', 'W', 'd', 'D', 's', 'S':
		t.emit(classEscape(e, t.inClass))
		t.afterClass = t.inClass
		return 2, nil
	case 'Q':
		return 0, errors.New(`\Q is not supported`)
	case 'Z':
		t.emit(`\z`)
		return 2, nil
	case 'b':
		if t.inClass {
			t.emit(`\x08`) // backspace
			return 2, nil
		}
	case 'p', 'P':
		if m := property.FindStringSubmatch(p); m != nil {
			// In a class with other items, Python folds it as Go does.
			alone := !t.inClass || (len(t.out) == t.body && strings.HasPrefix(p[len(m[0]):], "]"))
			t.property(m, alone)
			t.afterClass = t.inClass
			return len(m[0]), nil
		}
	case 'x':
		if m := hexEscape.FindStringSubmatch(p); m != nil {
			v, _ := strconv.ParseUint(m[1]+m[2], 16, 32)
			t.literal(rune(v), m[0])
			return len(m[0]), nil
		}
	}
	_, size := utf8.DecodeRuneInString(p[1:])
	t.emit(p[:1+size])
	return 1 + size, nil
}

const casedClass = `\p{Lu}\p{Ll}\p{Lt}`

var notCasedClass = sync.OnceValue(func() string {
	return ranges(func(r rune) bool { return !unicode.In(r, unicode.Lu, unicode.Ll, unicode.Lt) })
})

// property writes \p or \P. Ignoring case, Python reads a lone Lu, Ll or Lt as
// all three; Go only adds the other cases of each letter.
func (t *translation) property(m []string, alone bool) {
	name := m[3] + m[4]
	if !t.fold || !alone || (name != "Lu" && name != "Ll" && name != "Lt") {
		t.emit(m[0])
		return
	}
	negated := (m[1] == "P") != (m[2] == "^")
	switch {
	case t.inClass && negated:
		t.emit(notCasedClass())
	case t.inClass:
		t.emit(casedClass)
	case negated:
		t.emit(`(?-i:[^`, casedClass, `])`)
	default:
		t.emit(`[`, casedClass, `]`)
	}
}

// closeClass ends a class. Ignoring case, it adds the Turkish letters that
// Python would match with the class.
func (t *translation) closeClass() error {
	t.inClass = false
	body := string(t.out[t.body:])
	// Membership as written, without case folding. The class is negated so that
	// a leading ^ or ] in body keeps its meaning.
	others, err := regexp.Compile("(?-i)[^" + body + "]")
	if !t.fold || err != nil { // a bad class fails when the pattern is parsed
		t.emit("]")
		return nil
	}
	has := func(r string) bool { return !others.MatchString(r) }
	lower, upper, dotted, dotless := has("i"), has("I"), has("İ"), has("ı")
	switch {
	case lower || upper:
		if lower || dotted {
			t.emit("İ")
		}
		if upper || dotless {
			t.emit("ı")
		}
	case dotted && dotless:
		t.emit("i")
	case dotted || dotless:
		// The class needs i but not I, or the reverse, and folding gives both.
		if t.body-t.class > 1 {
			return errors.New("a negated class with only one of İ and ı is not supported")
		}
		letter := "i"
		if dotless {
			letter = "I"
		}
		class := string(t.out[t.class:])
		t.out = t.out[:t.class]
		t.emit("(?:", class, "]|(?-i:", letter, "))")
		return nil
	}
	t.emit("]")
	return nil
}

func startsWithClassEscape(s string) bool {
	return len(s) > 1 && s[0] == '\\' && strings.IndexByte("wWdDsS", s[1]) >= 0
}

func classEscape(e byte, inClass bool) string {
	var items string
	negated := e == 'W' || e == 'D' || e == 'S'
	switch e {
	case 'w', 'W':
		items = wordClass()
	case 'd', 'D':
		items = digitClass()
	case 's', 'S':
		items = spaceClass
	}
	switch {
	case !inClass && negated:
		return "[^" + items + "]"
	case !inClass:
		return "[" + items + "]"
	case e == 'W':
		return notWordClass()
	case e == 'S':
		return notSpaceClass()
	case e == 'D':
		return notDigitClass()
	}
	return items
}

// compiled is one pattern, ready to match as Python would.
type compiled struct {
	re       *regexp.Regexp
	prog     *syntax.Prog
	nullable bool // can match the empty string
	boundary bool // uses \b or \B
}

// compileRegex compiles a Python pattern with IGNORECASE, MULTILINE and DOTALL.
func compileRegex(pattern string) (compiled, error) {
	if len(pattern) > maxRegexBytes {
		return compiled{}, fmt.Errorf("longer than %d bytes", maxRegexBytes)
	}
	return compileExpr(pattern)
}

// compileExpr is compileRegex without the limit on the length of the pattern.
// The program limit still applies.
func compileExpr(pattern string) (compiled, error) {
	translated, err := translate(pattern)
	if err != nil {
		return compiled{}, err
	}
	expr := "(?ims)" + translated
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		// The code alone: the error would quote the translation, not the pattern.
		var se *syntax.Error
		if errors.As(err, &se) {
			return compiled{}, errors.New(se.Code.String())
		}
		return compiled{}, err
	}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil || len(prog.Inst) > maxProgram {
		return compiled{}, errors.New("the pattern is too large")
	}
	c := compiled{prog: prog}
	seen := make([]bool, len(prog.Inst))
	var walk func(pc uint32)
	walk = func(pc uint32) {
		if seen[pc] {
			return
		}
		seen[pc] = true
		switch i := &prog.Inst[pc]; i.Op {
		case syntax.InstMatch:
			c.nullable = true
		case syntax.InstAlt, syntax.InstAltMatch:
			walk(i.Out)
			walk(i.Arg)
		case syntax.InstCapture, syntax.InstNop, syntax.InstEmptyWidth:
			walk(i.Out)
		}
	}
	walk(uint32(prog.Start))
	// Only a pattern without empty matches goes to the standard matcher. The
	// parse above is not reused: regexp has no way to compile a syntax tree.
	if !c.nullable {
		if c.re, err = regexp.Compile(expr); err != nil {
			return compiled{}, errors.New("cannot compile")
		}
	}
	for _, i := range prog.Inst {
		if i.Op == syntax.InstEmptyWidth && syntax.EmptyOp(i.Arg)&(syntax.EmptyWordBoundary|syntax.EmptyNoWordBoundary) != 0 {
			c.boundary = true
		}
	}
	return c, nil
}

// findAll returns the first limit non-empty matches. unicodeWords says that text
// has a word character outside ASCII, where Go's \b is wrong.
func (c compiled) findAll(ctx context.Context, text string, unicodeWords bool, limit int) ([][]int, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The standard matcher is faster. It cannot skip empty matches without
	// storing them, so it only takes patterns that have none.
	if !c.nullable && !(c.boundary && unicodeWords) {
		return c.re.FindAllStringIndex(text, limit), nil
	}
	return c.findVM(ctx, text, limit)
}

type thread struct {
	pc    uint32
	start int
}

// threads is the list of live threads at one position, in order of priority.
type threads struct {
	list []thread
	seen []int // position + 1 at which each instruction was added
}

// add follows the empty transitions from pc. cond holds the assertions that are
// true at pos.
func (t *threads) add(prog *syntax.Prog, pc uint32, start, pos int, cond syntax.EmptyOp) {
	if t.seen[pc] == pos+1 {
		return
	}
	t.seen[pc] = pos + 1
	switch i := &prog.Inst[pc]; i.Op {
	case syntax.InstFail:
	case syntax.InstAlt, syntax.InstAltMatch:
		t.add(prog, i.Out, start, pos, cond)
		t.add(prog, i.Arg, start, pos, cond)
	case syntax.InstCapture, syntax.InstNop:
		t.add(prog, i.Out, start, pos, cond)
	case syntax.InstEmptyWidth:
		if syntax.EmptyOp(i.Arg)&^cond == 0 {
			t.add(prog, i.Out, start, pos, cond)
		}
	default:
		t.list = append(t.list, thread{pc, start})
	}
}

// conditions returns the assertions that hold between two runes; -1 is an end of
// the text. The word boundaries follow Unicode, unlike syntax.EmptyOpContext.
func conditions(before, after rune) syntax.EmptyOp {
	op := syntax.EmptyOpContext(before, after) &^ (syntax.EmptyWordBoundary | syntax.EmptyNoWordBoundary)
	if (before >= 0 && isWordRune(before)) != (after >= 0 && isWordRune(after)) {
		return op | syntax.EmptyWordBoundary
	}
	return op | syntax.EmptyNoWordBoundary
}

func runeAt(text string, pos int) (rune, int) {
	if pos >= len(text) {
		return -1, 0
	}
	return utf8.DecodeRuneInString(text[pos:])
}

// findVM is a leftmost-first Pike VM, like Go's own, with Unicode \b. It drops
// empty matches instead of returning them.
func (c compiled) findVM(ctx context.Context, text string, limit int) ([][]int, error) {
	prog := c.prog
	cur := &threads{seen: make([]int, len(prog.Inst))}
	next := &threads{seen: make([]int, len(prog.Inst))}
	var out [][]int
	for from := 0; from < len(text) && len(out) < limit; {
		clear(cur.seen)
		clear(next.seen)
		cur.list = cur.list[:0]
		before := rune(-1)
		if from > 0 {
			before, _ = utf8.DecodeLastRuneInString(text[:from])
		}
		var match []int
		r, width := runeAt(text, from)
		cond := conditions(before, r)
		for pos, steps := from, 0; ; steps++ {
			if steps&4095 == 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			if match == nil && width > 0 {
				cur.add(prog, uint32(prog.Start), pos, pos, cond)
			}
			if len(cur.list) == 0 && (match != nil || width == 0) {
				break
			}
			r2, width2 := runeAt(text, pos+width)
			nextCond := conditions(r, r2)
			next.list = next.list[:0]
		step:
			for _, th := range cur.list {
				i := &prog.Inst[th.pc]
				ok := false
				switch i.Op {
				case syntax.InstMatch:
					if th.start == pos {
						continue // empty
					}
					match = []int{th.start, pos}
					break step // the threads that follow have lower priority
				case syntax.InstRune:
					ok = i.MatchRune(r)
				case syntax.InstRune1:
					ok = r == i.Rune[0]
				case syntax.InstRuneAny:
					ok = true
				case syntax.InstRuneAnyNotNL:
					ok = r != '\n'
				}
				if ok && width > 0 {
					next.add(prog, i.Out, th.start, pos+width, nextCond)
				}
			}
			cur, next = next, cur
			if width == 0 {
				break
			}
			pos += width
			r, width, cond = r2, width2, nextCond
		}
		if match == nil {
			break
		}
		out = append(out, match)
		from = match[1]
	}
	return out, nil
}
