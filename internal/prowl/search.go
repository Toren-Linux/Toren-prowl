package prowl

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Hit is one matching line, cited by path and line, its text masked.
type Hit struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

// SearchOptions shape a search. Query is literal unless Regex is set; a query
// with no capital letter matches any case.
type SearchOptions struct {
	Query string
	Regex bool
	Glob  string // optional file filter, e.g. "*.go"
	Limit int    // default 30, at most 200
}

const maxLineChars = 300

func (o *SearchOptions) limit() int {
	switch {
	case o.Limit <= 0:
		return 30
	case o.Limit > 200:
		return 200
	}
	return o.Limit
}

// Search finds the query in the workspace, at the moment it is asked: there is
// no index to build or keep current. It uses ripgrep when it is installed
// (fast, and it honours .gitignore and skips hidden files), and a plain walk
// otherwise.
func (w *Workspace) Search(ctx context.Context, o SearchOptions) ([]Hit, error) {
	if strings.TrimSpace(o.Query) == "" {
		return nil, nil
	}
	if rg, err := exec.LookPath("rg"); err == nil {
		return w.searchRipgrep(ctx, rg, o)
	}
	return w.searchWalk(ctx, o)
}

func (w *Workspace) searchRipgrep(ctx context.Context, rg string, o SearchOptions) ([]Hit, error) {
	args := []string{"--json", "--smart-case", "--max-filesize", strconv.Itoa(MaxFileBytes),
		"--max-columns", "1000", "--max-count", "20", "--sort", "path"}
	for d := range skipDirs {
		args = append(args, "--glob", "!"+d+"/")
	}
	if o.Glob != "" {
		args = append(args, "--glob", o.Glob)
	}
	if !o.Regex {
		args = append(args, "--fixed-strings")
	}
	args = append(args, "--", o.Query, ".")
	cmd := exec.CommandContext(ctx, rg, args...)
	cmd.Dir = w.Root
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var hits []Hit
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() && len(hits) < o.limit() {
		var ev struct {
			Type string `json:"type"`
			Data struct {
				Path struct {
					Text string `json:"text"`
				} `json:"path"`
				Lines struct {
					Text string `json:"text"`
				} `json:"lines"`
				LineNumber int `json:"line_number"`
			} `json:"data"`
		}
		if json.Unmarshal(sc.Bytes(), &ev) != nil || ev.Type != "match" {
			continue
		}
		hits = append(hits, hit(strings.TrimPrefix(ev.Data.Path.Text, "./"), ev.Data.LineNumber, ev.Data.Lines.Text))
	}
	_ = cmd.Process.Kill()
	err = cmd.Wait()
	// 1 is "no match"; killing it early after the limit is not an error either.
	if err != nil && len(hits) == 0 {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			return nil, nil
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, &searchError{msg}
		}
	}
	return hits, nil
}

type searchError struct{ msg string }

func (e *searchError) Error() string { return "prowl: search: " + e.msg }

// searchWalk is the fallback without ripgrep: a walk that skips hidden and
// generated folders, big and binary files.
func (w *Workspace) searchWalk(ctx context.Context, o SearchOptions) ([]Hit, error) {
	match, err := matcher(o)
	if err != nil {
		return nil, err
	}
	var hits []Hit
	err = filepath.WalkDir(w.Root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return ctx.Err()
		}
		name := d.Name()
		if d.IsDir() {
			if path != w.Root && (skipDirs[name] || strings.HasPrefix(name, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || strings.HasPrefix(name, ".") {
			return nil
		}
		if o.Glob != "" {
			if ok, _ := filepath.Match(o.Glob, name); !ok {
				return nil
			}
		}
		if fi, err := d.Info(); err != nil || fi.Size() > MaxFileBytes {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil || isBinary(raw) {
			return nil
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if match(line) {
				hits = append(hits, hit(w.Rel(path), i+1, line))
				if len(hits) >= o.limit() {
					return filepath.SkipAll
				}
			}
		}
		return nil
	})
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].Path < hits[j].Path })
	return hits, err
}

func matcher(o SearchOptions) (func(string) bool, error) {
	smartCase := strings.ToLower(o.Query) == o.Query
	if o.Regex {
		expr := o.Query
		if smartCase {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, err
		}
		return re.MatchString, nil
	}
	if smartCase {
		q := strings.ToLower(o.Query)
		return func(s string) bool { return strings.Contains(strings.ToLower(s), q) }, nil
	}
	return func(s string) bool { return strings.Contains(s, o.Query) }, nil
}

func hit(path string, line int, text string) Hit {
	text = strings.TrimRight(text, "\r\n")
	masked, _ := MaskSecrets(text)
	if len(masked) > maxLineChars {
		masked = masked[:maxLineChars] + "…"
	}
	return Hit{Path: path, Line: line, Text: masked}
}

// Files lists workspace files (optionally matching a glob), the way the search
// sees them: ripgrep's file list when it is installed, a walk otherwise.
func (w *Workspace) Files(ctx context.Context, glob string, limit int) ([]string, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	var files []string
	if rg, err := exec.LookPath("rg"); err == nil {
		args := []string{"--files"}
		for d := range skipDirs {
			args = append(args, "--glob", "!"+d+"/")
		}
		if glob != "" {
			args = append(args, "--glob", glob)
		}
		cmd := exec.CommandContext(ctx, rg, args...)
		cmd.Dir = w.Root
		out, _ := cmd.Output()
		for _, f := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if f != "" {
				files = append(files, strings.TrimPrefix(f, "./"))
			}
		}
	} else {
		_ = filepath.WalkDir(w.Root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				if path != w.Root && (skipDirs[name] || strings.HasPrefix(name, ".")) {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasPrefix(name, ".") {
				return nil
			}
			if glob != "" {
				if ok, _ := filepath.Match(glob, name); !ok {
					return nil
				}
			}
			files = append(files, w.Rel(path))
			return nil
		})
	}
	sort.Strings(files)
	if len(files) > limit {
		files = files[:limit]
	}
	return files, nil
}
