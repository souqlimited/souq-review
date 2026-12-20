package diff

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func initRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitRun(t, dir, "init", "-b", "main")
	gitRun(t, dir, "config", "user.email", "dev@example.com")
	gitRun(t, dir, "config", "user.name", "Dev")
	return dir
}

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCollectRefs(t *testing.T) {
	dir := initRepo(t)
	writeFile(t, dir, "README.md", "# Demo\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "base")
	gitRun(t, dir, "checkout", "-b", "feature")
	writeFile(t, dir, "src/app.ts", "const a = 1;\nconst b = 2;\n")
	writeFile(t, dir, "package-lock.json", "{\"lockfileVersion\":3}\n")
	writeFile(t, dir, "assets/logo.png", "fakepng\x00binary")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "feature")

	res, err := Collect(dir, "main", "HEAD", nil)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(res.Files) != 1 {
		t.Fatalf("expected 1 file (lockfile and binary excluded), got %+v", res.Files)
	}
	fd := res.Files[0]
	if fd.Path != "src/app.ts" || !fd.New || len(fd.Added) != 2 {
		t.Fatalf("unexpected file diff: %+v", fd)
	}
	if fd.Added[0].Number != 1 || fd.Added[0].Text != "const a = 1;" {
		t.Errorf("unexpected first line: %+v", fd.Added[0])
	}
	if fd.Added[1].Number != 2 || fd.Added[1].Text != "const b = 2;" {
		t.Errorf("unexpected second line: %+v", fd.Added[1])
	}
	if !strings.Contains(res.Text, "diff --git a/src/app.ts b/src/app.ts") {
		t.Errorf("diff text missing header:\n%s", res.Text)
	}

	content, err := FileContent(dir, "HEAD", "src/app.ts")
	if err != nil || !strings.Contains(string(content), "const b = 2;") {
		t.Fatalf("FileContent: %q, %v", content, err)
	}

	excluded, err := Collect(dir, "main", "HEAD", []string{"src/*.ts"})
	if err != nil {
		t.Fatalf("Collect excluded: %v", err)
	}
	if len(excluded.Files) != 0 {
		t.Fatalf("expected all files excluded, got %+v", excluded.Files)
	}
}

func TestCollectWorkingTree(t *testing.T) {
	dir := initRepo(t)
	writeFile(t, dir, "README.md", "# Demo\n")
	writeFile(t, dir, "src/app.ts", "const a = 1;\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "base")
	writeFile(t, dir, "src/app.ts", "const a = 1;\nconst c = 3;\n")
	writeFile(t, dir, "notes/todo.txt", "hello\nworld\n")

	res, err := Collect(dir, "", "", nil)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	foundTracked := false
	foundUntracked := false
	for _, fd := range res.Files {
		switch fd.Path {
		case "src/app.ts":
			foundTracked = true
			if len(fd.Added) != 1 || fd.Added[0].Number != 2 || fd.Added[0].Text != "const c = 3;" {
				t.Errorf("unexpected tracked added lines: %+v", fd.Added)
			}
		case "notes/todo.txt":
			foundUntracked = true
			if !fd.New || len(fd.Added) != 2 || fd.Added[0].Text != "hello" || fd.Added[1].Number != 2 {
				t.Errorf("unexpected untracked diff: %+v", fd)
			}
		}
	}
	if !foundTracked || !foundUntracked {
		t.Fatalf("missing files: tracked=%v untracked=%v files=%+v", foundTracked, foundUntracked, res.Files)
	}

	content, err := FileContent(dir, "", "notes/todo.txt")
	if err != nil || string(content) != "hello\nworld\n" {
		t.Fatalf("worktree FileContent: %q, %v", string(content), err)
	}
	excluded, err := Collect(dir, "", "", []string{"notes/**"})
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range excluded.Files {
		if fd.Path == "notes/todo.txt" {
			t.Error("excluded untracked file was included")
		}
	}
}

func TestCollectNotGitRepo(t *testing.T) {
	if _, err := Collect(t.TempDir(), "", "", nil); err == nil {
		t.Error("expected error outside a git repository")
	}
}
