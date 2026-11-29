package prowl

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func project(t *testing.T) *Workspace {
	t.Helper()
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("main.go", "package main\n\nfunc HandleLogin() {}\nconst key = \"sk-proj-abcdefghijklmnopqrstuvwxyz0123\"\n")
	write("app/config.yaml", "db:\n  password: \"hunter2hunter2\"\n  url: postgres://app:s3cretpass@db/app\n")
	write(".env", "API_TOKEN=abcdefgh12345678\n")
	write("node_modules/x/index.js", "HandleLogin\n")
	ws, err := OpenWorkspace(root)
	if err != nil {
		t.Fatal(err)
	}
	return ws
}

func TestSearchCitesAndMasks(t *testing.T) {
	for _, mode := range []string{"ripgrep", "walk"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "walk" {
				t.Setenv("PATH", "")
			}
			ws := project(t)
			hits, err := ws.Search(context.Background(), SearchOptions{Query: "handlelogin"})
			if err != nil {
				t.Fatal(err)
			}
			if len(hits) != 1 || hits[0].Path != "main.go" || hits[0].Line != 3 {
				t.Fatalf("hits = %+v, want main.go:3 only (node_modules skipped)", hits)
			}
			hits, _ = ws.Search(context.Background(), SearchOptions{Query: "sk-proj"})
			if len(hits) != 1 || strings.Contains(hits[0].Text, "abcdefghijklmnop") {
				t.Fatalf("key not masked: %+v", hits)
			}
			hits, _ = ws.Search(context.Background(), SearchOptions{Query: "API_TOKEN"})
			if len(hits) != 0 {
				t.Fatalf("a hidden .env file was searched: %+v", hits)
			}
			hits, _ = ws.Search(context.Background(), SearchOptions{Query: `func \w+\(`, Regex: true, Glob: "*.go"})
			if len(hits) != 1 {
				t.Fatalf("regex+glob hits = %+v", hits)
			}
		})
	}
}

func TestReadRangeMasksAndCaps(t *testing.T) {
	ws := project(t)
	got, err := ws.ReadRange("app/config.yaml", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "hunter2hunter2") || strings.Contains(got, "s3cretpass") {
		t.Fatalf("secret not masked:\n%s", got)
	}
	if !strings.Contains(got, "2:   password: \"[REDACTED:assignment]\"") || !strings.Contains(got, "postgres://app:[REDACTED:url_password]@db/app") {
		t.Fatalf("unexpected masking:\n%s", got)
	}
	big := strings.Repeat("x\n", 1000)
	_ = os.WriteFile(filepath.Join(ws.Root, "big.txt"), []byte(big), 0o644)
	got, _ = ws.ReadRange("big.txt", 1, 0)
	if n := strings.Count(got, "\n"); n != MaxReadLines {
		t.Fatalf("read %d lines, want the cap %d", n, MaxReadLines)
	}
}

// A path or a symlink that leads outside the project is refused.
func TestReadRefusesOutsideTheWorkspace(t *testing.T) {
	ws := project(t)
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "id_rsa"), []byte("private"), 0o600)
	if err := os.Symlink(filepath.Join(outside, "id_rsa"), filepath.Join(ws.Root, "link")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"link", "../" + filepath.Base(outside) + "/id_rsa", "/etc/passwd", "node_modules/x/index.js"} {
		if _, err := ws.ReadRange(p, 1, 0); err == nil {
			t.Errorf("read %q, want a refusal", p)
		}
	}
}

func TestGenericMaskingLeavesCodeAlone(t *testing.T) {
	for in, want := range map[string]string{
		`password: "hunter2hunter2"`:           `password: "[REDACTED:assignment]"`,
		`"apiKey": "abcd1234efgh5678"`:         `"apiKey": "[REDACTED:assignment]"`,
		"export DB_PASSWORD=supersecret99":     "export DB_PASSWORD=[REDACTED:assignment]",
		"GITHUB_TOKEN_PATH=/run/secrets/gh":    "GITHUB_TOKEN_PATH=/run/secrets/gh",
		"https://user:pa55word@example.com/x":  "https://user:[REDACTED:url_password]@example.com/x",
		`token := getToken()`:                  `token := getToken()`,
		`password = os.Getenv("PASSWORD")`:     `password = os.Getenv("PASSWORD")`,
		`secret: "${{ secrets.DEPLOY_KEY }}"`:  `secret: "${{ secrets.DEPLOY_KEY }}"`,
		`const tokenizer = "wordpiece-tokens"`: `const tokenizer = "wordpiece-tokens"`,
	} {
		if got, _ := MaskSecrets(in); got != want {
			t.Errorf("MaskSecrets(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMCPRoundTrip(t *testing.T) {
	ws := project(t)
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"prowl_search","arguments":{"query":"HandleLogin"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"prowl_read","arguments":{"path":"../../etc/passwd"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"prowl_files","arguments":{"glob":"*.go"}}}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := NewMCPServer(ws).Serve(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("%d responses, want 5 (no reply to a notification):\n%s", len(lines), out.String())
	}
	var list struct {
		Result struct {
			Tools []struct{ Name string } `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal([]byte(lines[1]), &list)
	if len(list.Result.Tools) != 3 {
		t.Errorf("tools = %+v, want search, read, files", list.Result.Tools)
	}
	if !strings.Contains(lines[2], "main.go:3:") {
		t.Errorf("search reply: %s", lines[2])
	}
	if !strings.Contains(lines[3], `"isError":true`) {
		t.Errorf("reading outside the project was not refused: %s", lines[3])
	}
	if !strings.Contains(lines[4], "main.go") {
		t.Errorf("files reply: %s", lines[4])
	}
}
