package prowl

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWireAndUnwireAllTools(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpHome, ".config"))

	// Seed an existing Claude config key to ensure non-destructive merge.
	claudePath := filepath.Join(tmpHome, ".claude.json")
	if err := os.WriteFile(claudePath, []byte(`{"theme":"dark","mcpServers":{"other":{"command":"echo"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	wired, err := WireTools("", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(wired) != len(SupportedTools()) {
		t.Fatalf("expected %d tools wired, got %d", len(SupportedTools()), len(wired))
	}

	// Verify Claude preserved existing keys + added prowl.
	b, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	var claudeCfg map[string]any
	if err := json.Unmarshal(b, &claudeCfg); err != nil {
		t.Fatal(err)
	}
	if claudeCfg["theme"] != "dark" {
		t.Fatalf("existing claude key lost: %v", claudeCfg)
	}
	servers := claudeCfg["mcpServers"].(map[string]any)
	if _, ok := servers["prowl"]; !ok {
		t.Fatalf("prowl missing from claude mcpServers: %v", servers)
	}
	if _, ok := servers["other"]; !ok {
		t.Fatalf("other server removed from claude mcpServers: %v", servers)
	}

	// Verify OpenCode uses "mcp" and Codex uses TOML block.
	ocBytes, err := os.ReadFile(filepath.Join(tmpHome, ".config", "opencode", "opencode.json"))
	if err != nil || !strings.Contains(string(ocBytes), `"mcp"`) || !strings.Contains(string(ocBytes), `"prowl"`) {
		t.Fatalf("unexpected opencode config: %s (err=%v)", string(ocBytes), err)
	}
	codexBytes, err := os.ReadFile(filepath.Join(tmpHome, ".codex", "config.toml"))
	if err != nil || !strings.Contains(string(codexBytes), `[mcp_servers.prowl]`) {
		t.Fatalf("unexpected codex config: %s (err=%v)", string(codexBytes), err)
	}

	// Unwire all and verify prowl removed while preserving existing entries.
	if _, err := UnwireTools(""); err != nil {
		t.Fatal(err)
	}
	b2, _ := os.ReadFile(claudePath)
	if strings.Contains(string(b2), `"prowl"`) || !strings.Contains(string(b2), `"other"`) {
		t.Fatalf("unwire did not cleanly remove only prowl: %s", string(b2))
	}
	codex2, _ := os.ReadFile(filepath.Join(tmpHome, ".codex", "config.toml"))
	if strings.Contains(string(codex2), `[mcp_servers.prowl]`) {
		t.Fatalf("codex unwire failed: %s", string(codex2))
	}
}
