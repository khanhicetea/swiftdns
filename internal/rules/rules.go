// Package rules parses and matches dnscrypt-proxy compatible cloaking and
// forwarding rule files.
//
// Both file formats hold one rule per line: a pattern, whitespace, then a
// target. '#' starts a comment anywhere on a line and blank lines are ignored.
// Several lines with the same pattern accumulate their targets.
//
// Pattern syntax (same as dnscrypt-proxy):
//
//	=example.com   exact name only
//	example.com    the name and every subdomain
//	*.example.com  same as example.com (a leading "*" or "*." is a suffix rule)
//	ads.*          prefix match
//	*ads*          substring match
//	other * ? [    glob (path.Match)
//
// Matching is case-insensitive and ignores a trailing dot in the query name.
// When several rules match, an exact rule wins, then the longest suffix rule,
// then the first prefix/substring/glob rule in file order.
package rules

import (
	"bufio"
	"fmt"
	"io"
	"path"
	"strings"
)

// ParseError reports a problem on one line of a rules file.
type ParseError struct {
	Line int    // 1-based line number
	Msg  string // what is wrong
}

func (e *ParseError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Msg) }

func lineErr(line int, format string, args ...any) error {
	return &ParseError{Line: line, Msg: fmt.Sprintf(format, args...)}
}

type kind uint8

const (
	kindExact kind = iota
	kindSuffix
	kindPrefix
	kindSubstring
	kindGlob
)

// wildRule is a prefix, substring or glob rule, checked by linear scan.
type wildRule[V any] struct {
	kind kind
	pat  string
	val  *V
}

func (w *wildRule[V]) match(name string) bool {
	switch w.kind {
	case kindPrefix:
		return strings.HasPrefix(name, w.pat)
	case kindSubstring:
		return strings.Contains(name, w.pat)
	default:
		ok, _ := path.Match(w.pat, name)
		return ok
	}
}

// matcher maps patterns to accumulated values of type V.
type matcher[V any] struct {
	exact  map[string]*V
	suffix map[string]*V // key "" is the root: matches every name
	wild   []wildRule[V] // file order
	n      int           // distinct patterns
}

func newMatcher[V any]() *matcher[V] {
	return &matcher[V]{exact: map[string]*V{}, suffix: map[string]*V{}}
}

// add returns the value slot for pattern, creating it on first use so that
// repeated patterns accumulate into one rule at the first one's position.
func (m *matcher[V]) add(k kind, pat string) *V {
	switch k {
	case kindExact, kindSuffix:
		tbl := m.exact
		if k == kindSuffix {
			tbl = m.suffix
		}
		if v, ok := tbl[pat]; ok {
			return v
		}
		v := new(V)
		tbl[pat] = v
		m.n++
		return v
	default:
		for i := range m.wild {
			if m.wild[i].kind == k && m.wild[i].pat == pat {
				return m.wild[i].val
			}
		}
		v := new(V)
		m.wild = append(m.wild, wildRule[V]{kind: k, pat: pat, val: v})
		m.n++
		return v
	}
}

func (m *matcher[V]) match(qname string) (*V, bool) {
	name := normalize(qname)
	if v, ok := m.exact[name]; ok {
		return v, true
	}
	if len(m.suffix) > 0 {
		for s := name; ; {
			if v, ok := m.suffix[s]; ok {
				return v, true
			}
			if s == "" {
				break
			}
			_, s, _ = strings.Cut(s, ".") // "" after the last label: the root
		}
	}
	for i := range m.wild {
		if m.wild[i].match(name) {
			return m.wild[i].val, true
		}
	}
	return nil, false
}

// normalize lower-cases name and drops one trailing dot. It does not
// allocate when name is already lower case.
func normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// parsePattern classifies a rule pattern the way dnscrypt-proxy does and
// returns the normalized key to match against.
func parsePattern(p string) (kind, string, error) {
	p = strings.ToLower(p)
	if rest, ok := strings.CutPrefix(p, "="); ok {
		rest = strings.TrimSuffix(rest, ".")
		if rest == "" || strings.ContainsAny(rest, "*?[") {
			return 0, "", fmt.Errorf("invalid exact pattern %q", p)
		}
		return kindExact, rest, nil
	}
	if isGlob(p) {
		if _, err := path.Match(p, ""); err != nil {
			return 0, "", fmt.Errorf("invalid glob pattern %q: %v", p, err)
		}
		return kindGlob, strings.TrimSuffix(p, "."), nil
	}
	lead, trail := strings.HasPrefix(p, "*"), strings.HasSuffix(p, "*")
	switch {
	case lead && trail:
		if len(p) < 3 {
			return 0, "", fmt.Errorf("invalid substring pattern %q", p)
		}
		return kindSubstring, p[1 : len(p)-1], nil
	case trail:
		if len(p) < 2 {
			return 0, "", fmt.Errorf("invalid prefix pattern %q", p)
		}
		return kindPrefix, p[:len(p)-1], nil
	default:
		if p == "." {
			return kindSuffix, "", nil // root: every name
		}
		p = strings.TrimPrefix(strings.TrimPrefix(p, "*"), ".")
		p = strings.TrimSuffix(p, ".")
		if p == "" {
			return 0, "", fmt.Errorf("empty pattern")
		}
		return kindSuffix, p, nil
	}
}

// isGlob reports whether p needs path.Match: it has '?' or '[', or a '*'
// that is neither the first nor the last character.
func isGlob(p string) bool {
	for i, c := range p {
		switch {
		case c == '?' || c == '[':
			return true
		case c == '*' && i != 0 && i != len(p)-1:
			return true
		}
	}
	return false
}

// scanRules calls fn with the whitespace-separated fields of every
// non-empty, comment-stripped line.
func scanRules(r io.Reader, fn func(line int, fields []string) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		text := sc.Text()
		if n == 1 {
			text = strings.TrimPrefix(text, "\uFEFF")
		}
		text, _, _ = strings.Cut(text, "#")
		fields := strings.Fields(text)
		if len(fields) == 0 {
			continue
		}
		if err := fn(n, fields); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("line %d: %w", n+1, err)
	}
	return nil
}
