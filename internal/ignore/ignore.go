// Package ignore decides whether a path is covered by the ignore_paths list of
// .pipelineguard.yml. It is a small, documented subset of .gitignore and does
// no I/O. See docs/config.md for the rules.
package ignore

import (
	"fmt"
	"path"
	"strings"
)

// Matcher reports whether a path is ignored. The zero value ignores nothing.
type Matcher struct {
	rules []rule
}

// rule is one compiled pattern.
type rule struct {
	// segments are the pieces of the pattern between slashes. A segment that is
	// exactly "**" matches any number of directories.
	segments []string
	// dirOnly is true for a pattern with a trailing slash: it matches
	// directories, so only the ancestors of a path can match it.
	dirOnly bool
}

// New compiles the patterns. It fails on anything it would otherwise have to
// guess about, naming the pattern: an ignored path hides findings, so a
// pattern that does not mean what its author thinks must not be accepted.
func New(patterns []string) (Matcher, error) {
	var m Matcher
	for _, p := range patterns {
		r, err := compile(p)
		if err != nil {
			return Matcher{}, fmt.Errorf("pattern %q: %w", p, err)
		}
		m.rules = append(m.rules, r)
	}
	return m, nil
}

func compile(pattern string) (rule, error) {
	if strings.TrimSpace(pattern) == "" {
		return rule{}, fmt.Errorf("is empty")
	}
	if strings.HasPrefix(pattern, "!") {
		return rule{}, fmt.Errorf("negation (!) is not supported")
	}

	p := pattern
	anchored := false
	switch {
	case strings.HasPrefix(p, "./"):
		p, anchored = strings.TrimLeft(p[2:], "/"), true
	case strings.HasPrefix(p, "/"):
		p, anchored = strings.TrimLeft(p, "/"), true
	}
	dirOnly := strings.HasSuffix(p, "/")
	p = strings.TrimRight(p, "/")
	if p == "" {
		return rule{}, fmt.Errorf("matches nothing")
	}

	segments := strings.Split(p, "/")
	for _, s := range segments {
		switch s {
		case "":
			return rule{}, fmt.Errorf("has an empty path segment")
		case ".", "..":
			return rule{}, fmt.Errorf("%q segments are not supported", s)
		}
		// path.Match reports a malformed class even when the text does not match.
		if _, err := path.Match(s, ""); err != nil {
			return rule{}, fmt.Errorf("is malformed (check [ ] classes and \\ escapes)")
		}
	}

	// A pattern with a slash in the middle is relative to the root; one without
	// it can match at any depth, as in .gitignore.
	if !anchored && len(segments) == 1 {
		segments = append([]string{"**"}, segments...)
	}
	return rule{segments: segments, dirOnly: dirOnly}, nil
}

// Match reports whether path (slash-separated, relative to the repository root)
// is ignored: it matches a pattern or lives below a directory that does.
func (m Matcher) Match(p string) bool {
	if len(m.rules) == 0 {
		return false
	}
	p = strings.ReplaceAll(p, `\`, "/")
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	p = strings.Trim(p, "/")
	if p == "" {
		return false
	}
	parts := strings.Split(p, "/")

	for _, r := range m.rules {
		// Each prefix is a candidate "directory (or file) that the pattern names".
		last := len(parts)
		if r.dirOnly {
			last--
		}
		for k := 1; k <= last; k++ {
			if matchSegments(r.segments, parts[:k]) {
				return true
			}
		}
	}
	return false
}

// matchSegments matches the whole of parts against pattern. A "**" matches zero
// or more directories, except as the last segment, where it needs at least one
// (like "a/**" in .gitignore, which ignores what is inside a, not a itself).
func matchSegments(pattern, parts []string) bool {
	if len(pattern) == 0 {
		return len(parts) == 0
	}
	if pattern[0] == "**" {
		rest := pattern[1:]
		if len(rest) == 0 {
			return len(parts) > 0
		}
		for skip := 0; skip <= len(parts); skip++ {
			if matchSegments(rest, parts[skip:]) {
				return true
			}
		}
		return false
	}
	if len(parts) == 0 {
		return false
	}
	ok, err := path.Match(pattern[0], parts[0])
	if err != nil || !ok {
		return false
	}
	return matchSegments(pattern[1:], parts[1:])
}
