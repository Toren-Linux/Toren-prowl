package prowl

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ToolWireTarget describes a coding tool's binary detection and MCP config file.
type ToolWireTarget struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Binaries   []string `json:"binaries"`
	Installed  bool     `json:"installed"`
	ConfigPath string   `json:"config_path"`
	Wired      bool     `json:"wired"`
	Format     string   `json:"format"` // json-mcpServers | opencode-mcp | zed-context | codex-toml
}

func homeDir() string {
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	return "/root"
}

func xdgConfigHome() string {
	if c := os.Getenv("XDG_CONFIG_HOME"); c != "" {
		return c
	}
	return filepath.Join(homeDir(), ".config")
}

// SupportedTools returns all supported coding agents/editors that can access Prowl.
func SupportedTools() []ToolWireTarget {
	h := homeDir()
	cfg := xdgConfigHome()
	return []ToolWireTarget{
		{
			ID:         "claude",
			Name:       "Claude Code",
			Binaries:   []string{"claude"},
			ConfigPath: filepath.Join(h, ".claude.json"),
			Format:     "json-mcpServers",
		},
		{
			ID:         "opencode",
			Name:       "OpenCode CLI",
			Binaries:   []string{"opencode"},
			ConfigPath: filepath.Join(cfg, "opencode", "opencode.json"),
			Format:     "opencode-mcp",
		},
		{
			ID:         "codex",
			Name:       "Codex CLI",
			Binaries:   []string{"codex"},
			ConfigPath: filepath.Join(h, ".codex", "config.toml"),
			Format:     "codex-toml",
		},
		{
			ID:         "gemini",
			Name:       "Gemini CLI",
			Binaries:   []string{"gemini"},
			ConfigPath: filepath.Join(h, ".gemini", "settings.json"),
			Format:     "json-mcpServers",
		},
		{
			ID:         "antigravity",
			Name:       "Antigravity",
			Binaries:   []string{"antigravity", "agy"},
			ConfigPath: filepath.Join(h, ".gemini", "antigravity", "mcp_config.json"),
			Format:     "json-mcpServers",
		},
		{
			ID:         "cursor",
			Name:       "Cursor",
			Binaries:   []string{"cursor"},
			ConfigPath: filepath.Join(h, ".cursor", "mcp.json"),
			Format:     "json-mcpServers",
		},
		{
			ID:         "windsurf",
			Name:       "Windsurf",
			Binaries:   []string{"windsurf"},
			ConfigPath: filepath.Join(h, ".codeium", "windsurf", "mcp_config.json"),
			Format:     "json-mcpServers",
		},
		{
			ID:         "zed",
			Name:       "Zed",
			Binaries:   []string{"zed", "zeditor"},
			ConfigPath: filepath.Join(cfg, "zed", "settings.json"),
			Format:     "zed-context",
		},
	}
}

// ToolStatus checks installation and MCP wiring status for all supported tools.
func ToolStatus() []ToolWireTarget {
	tools := SupportedTools()
	for i := range tools {
		for _, bin := range tools[i].Binaries {
			if _, err := exec.LookPath(bin); err == nil {
				tools[i].Installed = true
				break
			}
		}
		tools[i].Wired = isToolWired(tools[i])
	}
	return tools
}

// WireTools registers Prowl's MCP server into the specified tool (or all/installed tools).
func WireTools(target string, onlyInstalled bool) ([]ToolWireTarget, error) {
	tools := ToolStatus()
	var updated []ToolWireTarget
	matched := false
	for _, t := range tools {
		if target != "" && t.ID != target {
			continue
		}
		matched = true
		if onlyInstalled && !t.Installed {
			continue
		}
		if err := writeToolWire(t, true); err != nil {
			return updated, fmt.Errorf("wire %s (%s): %w", t.ID, t.ConfigPath, err)
		}
		t.Wired = true
		updated = append(updated, t)
	}
	if target != "" && !matched {
		return nil, fmt.Errorf("unknown tool %q", target)
	}
	return updated, nil
}

// UnwireTools removes Prowl's MCP registration from the specified tool (or all tools).
func UnwireTools(target string) ([]ToolWireTarget, error) {
	tools := ToolStatus()
	var updated []ToolWireTarget
	matched := false
	for _, t := range tools {
		if target != "" && t.ID != target {
			continue
		}
		matched = true
		if err := writeToolWire(t, false); err != nil {
			return updated, fmt.Errorf("unwire %s (%s): %w", t.ID, t.ConfigPath, err)
		}
		t.Wired = false
		updated = append(updated, t)
	}
	if target != "" && !matched {
		return nil, fmt.Errorf("unknown tool %q", target)
	}
	return updated, nil
}

func isToolWired(t ToolWireTarget) bool {
	b, err := os.ReadFile(t.ConfigPath)
	if err != nil {
		return false
	}
	if t.Format == "codex-toml" {
		return strings.Contains(string(b), "[mcp_servers.prowl]")
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		return false
	}
	key := jsonSectionKey(t.Format)
	sec, ok := root[key].(map[string]any)
	if !ok {
		return false
	}
	_, exists := sec["prowl"]
	return exists
}

func jsonSectionKey(format string) string {
	switch format {
	case "opencode-mcp":
		return "mcp"
	case "zed-context":
		return "context_servers"
	default:
		return "mcpServers"
	}
}

func writeToolWire(t ToolWireTarget, enable bool) error {
	if t.Format == "codex-toml" {
		return writeCodexTOML(t.ConfigPath, enable)
	}
	if !enable {
		if _, err := os.Stat(t.ConfigPath); os.IsNotExist(err) {
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(t.ConfigPath), 0o755); err != nil {
		return err
	}

	root := map[string]any{}
	if b, err := os.ReadFile(t.ConfigPath); err == nil && len(strings.TrimSpace(string(b))) > 0 {
		if err := json.Unmarshal(b, &root); err != nil {
			return fmt.Errorf("parse existing json: %w", err)
		}
	}

	secKey := jsonSectionKey(t.Format)
	sec, _ := root[secKey].(map[string]any)
	if sec == nil {
		if !enable {
			return nil
		}
		sec = map[string]any{}
	}

	if enable {
		sec["prowl"] = prowlEntryForFormat(t.Format)
		root[secKey] = sec
	} else {
		delete(sec, "prowl")
		root[secKey] = sec
	}

	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(t.ConfigPath, append(out, '\n'), 0o644)
}

func prowlEntryForFormat(format string) map[string]any {
	switch format {
	case "opencode-mcp":
		return map[string]any{
			"type":    "local",
			"command": []string{"toren-prowl", "mcp", "--root", "."},
			"enabled": true,
		}
	case "zed-context":
		return map[string]any{
			"source": "custom",
			"command": map[string]any{
				"path": "toren-prowl",
				"args": []string{"mcp", "--root", "."},
			},
		}
	default:
		return map[string]any{
			"command": "toren-prowl",
			"args":    []string{"mcp", "--root", "."},
		}
	}
}

const codexBlock = "\n[mcp_servers.prowl]\ncommand = \"toren-prowl\"\nargs = [\"mcp\", \"--root\", \".\"]\n"

func writeCodexTOML(path string, enable bool) error {
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	content := string(b)
	cleaned := removeCodexProwlBlock(content)
	if !enable {
		if os.IsNotExist(err) || cleaned == content {
			return nil
		}
		return os.WriteFile(path, []byte(cleaned), 0o644)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if cleaned != "" && !strings.HasSuffix(cleaned, "\n") {
		cleaned += "\n"
	}
	return os.WriteFile(path, []byte(strings.TrimLeft(cleaned+codexBlock, "\n")), 0o644)
}

func removeCodexProwlBlock(s string) string {
	lines := strings.Split(s, "\n")
	var out []string
	skipping := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "[mcp_servers.prowl]" {
			skipping = true
			continue
		}
		if skipping && strings.HasPrefix(trimmed, "[") {
			skipping = false
		}
		if !skipping {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}
