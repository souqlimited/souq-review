// Package glob implements the small path glob dialect used for exclusions.
package glob

import (
	"path"
	"regexp"
	"strings"
)

// Match reports whether a slash-separated path matches a pattern supporting
// *, ? and **.
func Match(pattern, name string) bool {
	pattern = strings.TrimSpace(pattern)
	name = strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "./")
	if pattern == "" {
		return false
	}
	if !strings.Contains(pattern, "/") {
		// Bare file names match at any depth.
		if ok, _ := path.Match(pattern, path.Base(name)); ok {
			return true
		}
	}
	re, err := compile(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(name)
}

// MatchAny reports whether any pattern matches.
func MatchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if Match(p, name) {
			return true
		}
	}
	return false
}

func compile(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch c {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				i++
				if i+1 < len(pattern) && pattern[i+1] == '/' {
					i++
					b.WriteString("(?:.*/)?")
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '.', '+', '(', ')', '|', '^', '$', '{', '}', '[', ']', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}
