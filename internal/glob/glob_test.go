package glob

import "testing"

func TestMatch(t *testing.T) {
	cases := []struct {
		pattern string
		name    string
		want    bool
	}{
		{"**/vendor/**", "src/vendor/lib/a.go", true},
		{"**/vendor/**", "vendor/a.go", true},
		{"**/vendor/**", "src/app.go", false},
		{"**/package-lock.json", "package-lock.json", true},
		{"**/package-lock.json", "web/package-lock.json", true},
		{"*.md", "README.md", true},
		{"*.md", "docs/README.md", true}, // bare names match at any depth
		{"docs/*.md", "docs/README.md", true},
		{"docs/*.md", "src/README.md", false},
		{"src/*.go", "src/main.go", true},
		{"src/*.go", "src/sub/main.go", false},
		{"**/*.min.js", "static/app.min.js", true},
		{"**/*.min.js", "app.min.js", true},
		{"", "a.go", false},
	}
	for _, tc := range cases {
		if got := Match(tc.pattern, tc.name); got != tc.want {
			t.Errorf("Match(%q, %q) = %v, want %v", tc.pattern, tc.name, got, tc.want)
		}
	}
}

func TestMatchAny(t *testing.T) {
	if !MatchAny([]string{"**/vendor/**", "**/*.lock"}, "web/yarn.lock") {
		t.Error("expected yarn.lock to match")
	}
	if MatchAny(nil, "src/main.go") {
		t.Error("empty patterns should not match")
	}
}
