package codexbridge

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func missingCodex(string) (string, error) { return "", exec.ErrNotFound }

func installTestCodex(t *testing.T, root, version string, at time.Time) string {
	t.Helper()
	p := filepath.Join(root, "OpenAI", "Codex", "bin", version, "codex.exe")
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("not executed"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, at, at); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCodexExecutableDesktopFallbackWithoutPATH(t *testing.T) {
	root := t.TempDir()
	now := time.Now().Add(-time.Hour)
	installTestCodex(t, root, "old", now)
	want := installTestCodex(t, root, "current", now.Add(time.Minute))
	installTestCodex(t, root, ".staging-update", now.Add(2*time.Minute))
	got, err := findCodexExecutable("", "windows", root, missingCodex)
	if err != nil || got != want {
		t.Fatalf("got=%q err=%v want=%q", got, err, want)
	}
	// Updates must be rediscovered, rather than cached for the server lifetime.
	want = installTestCodex(t, root, "next", now.Add(3*time.Minute))
	got, err = findCodexExecutable("", "windows", root, missingCodex)
	if err != nil || got != want {
		t.Fatalf("update got=%q err=%v", got, err)
	}
}

func TestCodexExecutableOverrideAndPATHPrecedence(t *testing.T) {
	root := t.TempDir()
	installTestCodex(t, root, "current", time.Now())
	for _, override := range []string{"", "  explicit.exe  "} {
		var searched string
		got, err := findCodexExecutable(override, "windows", root, func(s string) (string, error) { searched = s; return "trusted.exe", nil })
		want := "codex.exe"
		if override != "" {
			want = "explicit.exe"
		}
		if err != nil || got != "trusted.exe" || searched != want {
			t.Fatalf("got=%q search=%q err=%v", got, searched, err)
		}
	}
	if _, err := findCodexExecutable("removed.exe", "windows", root, missingCodex); err == nil || !strings.Contains(err.Error(), "CYBERSTRIKE_CODEX_BIN") {
		t.Fatal("invalid explicit configuration must not silently switch executables")
	}
	if _, err := findCodexExecutable("codex.cmd", "windows", root, func(s string) (string, error) { return s, nil }); err == nil {
		t.Fatal("accepted cmd shim")
	}
}

func TestCodexExecutableIgnoresIncompleteOrRelativeInstallations(t *testing.T) {
	root := t.TempDir()
	installTestCodex(t, root, ".staging-only", time.Now())
	if err := os.MkdirAll(filepath.Join(root, "OpenAI", "Codex", "bin", "bad", "codex.exe"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, local := range []string{root, "relative", ""} {
		if got, err := findCodexExecutable("", "windows", local, missingCodex); err == nil || got != "" {
			t.Fatalf("unexpected candidate %q", got)
		}
	}
}

func TestCodexExecutableRejectsCurrentDirectoryPATHMatch(t *testing.T) {
	_, err := findCodexExecutable("", "windows", t.TempDir(), func(string) (string, error) { return "codex.exe", exec.ErrDot })
	if err == nil {
		t.Fatal("accepted untrusted current-directory executable")
	}
}

func TestCodexExecutableNonWindowsUsesPATHOnly(t *testing.T) {
	root := t.TempDir()
	installTestCodex(t, root, "current", time.Now())
	if _, err := findCodexExecutable("", "linux", root, missingCodex); err == nil {
		t.Fatal("used Windows installation on another platform")
	}
	got, err := findCodexExecutable("", "linux", root, func(name string) (string, error) {
		if name != "codex" {
			return "", errors.New("wrong name")
		}
		return "/usr/bin/codex", nil
	})
	if err != nil || got != "/usr/bin/codex" {
		t.Fatalf("got=%q err=%v", got, err)
	}
}
