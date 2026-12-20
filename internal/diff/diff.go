// Package diff collects a pull request or working tree diff and exposes the
// added lines and head file content for review.
package diff

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/souqlimited/souq-review/internal/glob"
)

const maxFileBytes = 1 << 20

// Line is one added line with its new file line number.
type Line struct {
	Number int
	Text   string
}

// FileDiff holds the added lines of one changed file.
type FileDiff struct {
	Path      string
	OldPath   string
	New       bool
	Untracked bool
	Added     []Line
}

// Result is the collected change set.
type Result struct {
	Files []FileDiff
	Text  string // unified diff text (unredacted)
}

// Collect gathers changes between base and head, or against HEAD plus
// untracked files when base is empty. Excluded and binary files are skipped.
func Collect(repo, base, head string, exclude []string) (Result, error) {
	return collect(repo, base, head, exclude, true)
}

// CollectWithOptions is Collect with control over untracked files.
func CollectWithOptions(repo, base, head string, exclude []string, includeUntracked bool) (Result, error) {
	return collect(repo, base, head, exclude, includeUntracked)
}

func collect(repo, base, head string, exclude []string, includeUntracked bool) (Result, error) {
	repo = filepath.Clean(repo)
	if _, err := os.Stat(repo); err != nil {
		return Result{}, fmt.Errorf("repository path: %w", err)
	}
	root, err := gitOutput(repo, "rev-parse", "--show-toplevel")
	if err != nil {
		return Result{}, errors.New("not a git repository")
	}
	_ = root

	var chunks []string
	base = strings.TrimSpace(base)
	head = strings.TrimSpace(head)
	if base != "" {
		if head == "" {
			head = "HEAD"
		}
		out, err := gitOutput(repo, "diff", "--no-color", "--unified=0", "--find-renames", "--diff-filter=ACMR", base+"..."+head)
		if err != nil {
			return Result{}, fmt.Errorf("git diff %s...%s: %w", base, head, err)
		}
		chunks = splitChunks(out)
	} else {
		if head == "" {
			head = "HEAD"
		}
		out, err := gitOutput(repo, "diff", "--no-color", "--unified=0", "--find-renames", "--diff-filter=ACMR", head)
		if err != nil {
			return Result{}, fmt.Errorf("git diff %s: %w", head, err)
		}
		chunks = splitChunks(out)
		if includeUntracked {
			untracked, err := gitOutput(repo, "ls-files", "--others", "--exclude-standard")
			if err != nil {
				return Result{}, fmt.Errorf("list untracked files: %w", err)
			}
			for _, rel := range strings.Split(strings.TrimSpace(untracked), "\n") {
				rel = strings.TrimSpace(rel)
				if rel == "" || skipPath(rel, exclude) {
					continue
				}
				chunk, ok := syntheticNewFile(repo, rel)
				if ok {
					chunks = append(chunks, chunk)
				}
			}
		}
	}

	res := Result{}
	var kept []string
	for _, chunk := range chunks {
		parsed, ok := parseChunk(chunk)
		if !ok || skipPath(parsed.Path, exclude) {
			continue
		}
		res.Files = append(res.Files, parsed)
		kept = append(kept, strings.TrimRight(chunk, "\n"))
	}
	res.Text = strings.Join(kept, "\n")
	if res.Text != "" {
		res.Text += "\n"
	}
	return res, nil
}

// FileContent returns the file content at ref, or from the working tree when
// ref is empty.
func FileContent(repo, ref, rel string) ([]byte, error) {
	if strings.TrimSpace(ref) == "" {
		p := filepath.Join(repo, filepath.FromSlash(rel))
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if st.IsDir() || st.Size() > maxFileBytes {
			return nil, fmt.Errorf("file %s skipped (directory or larger than 1MB)", rel)
		}
		return os.ReadFile(p)
	}
	out, err := gitBytes(repo, "show", ref+":"+rel)
	if err != nil {
		return nil, err
	}
	if len(out) > maxFileBytes {
		return nil, fmt.Errorf("file %s is larger than 1MB", rel)
	}
	return out, nil
}

func splitChunks(text string) []string {
	if !strings.Contains(text, "diff --git ") {
		return nil
	}
	parts := strings.Split(text, "\ndiff --git ")
	chunks := make([]string, 0, len(parts))
	for i, p := range parts {
		if i == 0 {
			p = strings.TrimPrefix(p, "diff --git ")
		}
		p = "diff --git " + p
		if strings.TrimSpace(p) != "" && p != "diff --git " {
			chunks = append(chunks, p)
		}
	}
	return chunks
}

func parseChunk(chunk string) (FileDiff, bool) {
	fd := FileDiff{}
	lines := strings.Split(chunk, "\n")
	if len(lines) == 0 {
		return fd, false
	}
	newFile := false
	binary := false
	curLine := 0
	for _, raw := range lines {
		line := strings.TrimSuffix(raw, "\r")
		switch {
		case strings.HasPrefix(line, "diff --git "):
			// diff --git a/old b/new
			rest := strings.TrimPrefix(line, "diff --git ")
			if idx := strings.LastIndex(rest, " b/"); idx >= 0 {
				oldPart := strings.TrimPrefix(rest[:idx], "a/")
				fd.OldPath = oldPart
				fd.Path = rest[idx+3:]
			}
		case strings.HasPrefix(line, "new file mode"):
			newFile = true
		case strings.HasPrefix(line, "Binary files ") || strings.HasPrefix(line, "GIT binary patch"):
			binary = true
		case strings.HasPrefix(line, "+++ "):
			p := strings.TrimPrefix(line, "+++ ")
			p = strings.TrimPrefix(p, "b/")
			if p == "/dev/null" {
				return fd, false
			}
			if p != "" {
				fd.Path = unquoteGitPath(p)
			}
		case strings.HasPrefix(line, "@@ "):
			start, ok := parseNewStart(line)
			if ok {
				curLine = start
			}
		case strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
			fd.Added = append(fd.Added, Line{Number: curLine, Text: line[1:]})
			curLine++
		case strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---"):
			// deletion: does not advance the new line counter
		case strings.HasPrefix(line, " "):
			curLine++
		}
	}
	if binary || fd.Path == "" {
		return fd, false
	}
	fd.New = newFile
	return fd, true
}

func parseNewStart(header string) (int, bool) {
	idx := strings.Index(header, " +")
	if idx < 0 {
		return 0, false
	}
	rest := header[idx+2:]
	end := strings.IndexAny(rest, ", ")
	if end >= 0 {
		rest = rest[:end]
	}
	n, err := strconv.Atoi(rest)
	if err != nil {
		return 0, false
	}
	return n, true
}

func syntheticNewFile(repo, rel string) (string, bool) {
	data, err := FileContent(repo, "", rel)
	if err != nil || bytes.IndexByte(data, 0) >= 0 {
		return "", false
	}
	content := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	var b strings.Builder
	fmt.Fprintf(&b, "diff --git a/%s b/%s\n", rel, rel)
	fmt.Fprintf(&b, "new file mode 100644\n--- /dev/null\n+++ b/%s\n", rel)
	fmt.Fprintf(&b, "@@ -0,0 +1,%d @@\n", len(lines))
	for _, l := range lines {
		b.WriteString("+")
		b.WriteString(l)
		b.WriteString("\n")
	}
	return b.String(), true
}

func unquoteGitPath(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, `"`) && strings.HasSuffix(p, `"`) && len(p) >= 2 {
		if unq, err := strconv.Unquote(p); err == nil {
			return unq
		}
	}
	return p
}

func skipPath(rel string, exclude []string) bool {
	rel = filepath.ToSlash(rel)
	if glob.MatchAny(exclude, rel) {
		return true
	}
	base := strings.ToLower(filepath.Base(rel))
	switch base {
	case "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "cargo.lock",
		"composer.lock", "poetry.lock", "gemfile.lock":
		return true
	}
	lower := strings.ToLower(rel)
	for _, ext := range []string{".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar", ".wasm", ".exe", ".dll", ".so", ".dylib", ".min.js", ".min.css", ".map"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func gitOutput(repo string, args ...string) (string, error) {
	out, err := gitBytes(repo, args...)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func gitBytes(repo string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return stdout.Bytes(), nil
}
