package prowl

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// MaxFileBytes is the largest file prowl reads or searches; bigger files are
// generated output or data, not code worth handing to an agent.
const MaxFileBytes = 1 << 20

// MaxReadLines caps one read, so a single call cannot pull a whole large file.
const MaxReadLines = 400

// skipDirs are never searched, listed or read.
var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, ".next": true,
	"dist": true, "build": true, "target": true, ".cache": true, "__pycache__": true,
	".venv": true, "venv": true,
}

// Workspace is the one directory prowl may read. Every path an agent names is
// resolved, symlinks included, and refused when it lands outside it, so a link
// inside the project cannot hand out ~/.ssh or /etc.
type Workspace struct {
	Root string // absolute, symlinks resolved
}

// OpenWorkspace resolves root to an absolute, symlink-free directory.
func OpenWorkspace(root string) (*Workspace, error) {
	if root == "" {
		root = "."
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("prowl: %s is not a directory", root)
	}
	return &Workspace{Root: real}, nil
}

var errOutside = errors.New("prowl: path is outside the workspace")

// Resolve turns a workspace-relative path into an absolute one inside the root,
// following symlinks, and refuses anything outside it or in a skipped folder.
func (w *Workspace) Resolve(rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) {
		return "", errOutside
	}
	full := filepath.Join(w.Root, filepath.FromSlash(rel))
	real, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", err
	}
	if !w.inside(real) {
		return "", errOutside
	}
	inner, _ := filepath.Rel(w.Root, real)
	for _, part := range strings.Split(filepath.ToSlash(inner), "/") {
		if skipDirs[part] {
			return "", fmt.Errorf("prowl: %s is in a folder prowl does not read", rel)
		}
	}
	return real, nil
}

func (w *Workspace) inside(path string) bool {
	if path == w.Root {
		return true
	}
	return strings.HasPrefix(path, w.Root+string(filepath.Separator))
}

// Rel is path relative to the root, with forward slashes.
func (w *Workspace) Rel(path string) string {
	r, err := filepath.Rel(w.Root, path)
	if err != nil {
		return path
	}
	return filepath.ToSlash(r)
}

// ReadRange returns lines start..end (1-based, end 0 for the end, at most
// MaxReadLines) of a workspace file, numbered, with secrets masked.
func (w *Workspace) ReadRange(rel string, start, end int) (string, error) {
	full, err := w.Resolve(rel)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(full)
	if err != nil {
		return "", err
	}
	if fi.IsDir() {
		return "", fmt.Errorf("prowl: %s is a directory", rel)
	}
	if fi.Size() > MaxFileBytes {
		return "", fmt.Errorf("prowl: %s is larger than %d bytes", rel, MaxFileBytes)
	}
	raw, err := os.ReadFile(full)
	if err != nil {
		return "", err
	}
	if isBinary(raw) {
		return "", fmt.Errorf("prowl: %s is not a text file", rel)
	}
	masked, _ := MaskSecrets(string(raw))
	lines := strings.Split(masked, "\n")
	if start < 1 {
		start = 1
	}
	if end <= 0 || end > len(lines) {
		end = len(lines)
	}
	if start > end {
		return "", fmt.Errorf("prowl: invalid line range %d-%d (file has %d lines)", start, end, len(lines))
	}
	if end-start+1 > MaxReadLines {
		end = start + MaxReadLines - 1
	}
	var b strings.Builder
	for i := start; i <= end; i++ {
		fmt.Fprintf(&b, "%d: %s\n", i, lines[i-1])
	}
	return b.String(), nil
}

func isBinary(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return true
	}
	return !utf8.Valid(b)
}
