//! Coding-tool detection and MCP configuration wiring.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::json::marshal_indent;
use crate::util::{look_path, mkdir_all_mode, write_file_mode};
use crate::{ProwlError, Result};

/// ToolWireTarget describes a coding tool's binary detection and MCP config
/// file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolWireTarget {
    pub id: String,
    pub name: String,
    pub binaries: Vec<String>,
    pub installed: bool,
    pub config_path: String,
    pub wired: bool,
    pub format: String,
}

fn home_dir() -> String {
    match env::var("HOME") {
        Ok(h) if !h.is_empty() => h,
        _ => "/root".to_string(),
    }
}

fn xdg_config_home() -> String {
    match env::var("XDG_CONFIG_HOME") {
        Ok(c) if !c.is_empty() => c,
        _ => join_path(&home_dir(), &[".config"]),
    }
}

fn join_path(base: &str, parts: &[&str]) -> String {
    let mut p = PathBuf::from(base);
    for part in parts {
        p.push(part);
    }
    p.to_string_lossy().into_owned()
}

/// SupportedTools returns all supported coding agents/editors that can access
/// Prowl.
pub fn supported_tools() -> Vec<ToolWireTarget> {
    let h = home_dir();
    let cfg = xdg_config_home();
    let tool = |id: &str, name: &str, binaries: &[&str], config_path: String, format: &str| {
        ToolWireTarget {
            id: id.to_string(),
            name: name.to_string(),
            binaries: binaries.iter().map(|s| s.to_string()).collect(),
            installed: false,
            config_path,
            wired: false,
            format: format.to_string(),
        }
    };
    vec![
        tool(
            "claude",
            "Claude Code",
            &["claude"],
            join_path(&h, &[".claude.json"]),
            "json-mcpServers",
        ),
        tool(
            "opencode",
            "OpenCode CLI",
            &["opencode"],
            join_path(&cfg, &["opencode", "opencode.json"]),
            "opencode-mcp",
        ),
        tool(
            "codex",
            "Codex CLI",
            &["codex"],
            join_path(&h, &[".codex", "config.toml"]),
            "codex-toml",
        ),
        tool(
            "gemini",
            "Gemini CLI",
            &["gemini"],
            join_path(&h, &[".gemini", "settings.json"]),
            "json-mcpServers",
        ),
        tool(
            "antigravity",
            "Antigravity",
            &["antigravity", "agy"],
            join_path(&h, &[".gemini", "config", "mcp_config.json"]),
            "json-mcpServers",
        ),
        tool(
            "cursor",
            "Cursor",
            &["cursor"],
            join_path(&h, &[".cursor", "mcp.json"]),
            "json-mcpServers",
        ),
        tool(
            "windsurf",
            "Windsurf",
            &["windsurf"],
            join_path(&h, &[".codeium", "windsurf", "mcp_config.json"]),
            "json-mcpServers",
        ),
        tool(
            "zed",
            "Zed",
            &["zed", "zeditor"],
            join_path(&cfg, &["zed", "settings.json"]),
            "zed-context",
        ),
    ]
}

/// ToolStatus checks installation and MCP wiring status for all supported
/// tools.
pub fn tool_status() -> Vec<ToolWireTarget> {
    let mut tools = supported_tools();
    for t in &mut tools {
        t.installed = t.binaries.iter().any(|bin| look_path(bin).is_some());
        t.wired = is_tool_wired(t);
    }
    tools
}

/// WireTools registers Prowl's MCP server into the specified tool (or
/// all/installed tools).
pub fn wire_tools(target: &str, only_installed: bool) -> Result<Vec<ToolWireTarget>> {
    let tools = tool_status();
    let mut updated: Vec<ToolWireTarget> = Vec::new();
    let mut matched = false;
    // one tool's broken settings must not keep the others out
    let mut failed: Vec<String> = Vec::new();
    for mut t in tools {
        if !target.is_empty() && t.id != target {
            continue;
        }
        matched = true;
        if only_installed && !t.installed {
            continue;
        }
        if let Err(e) = write_tool_wire(&t, true) {
            failed.push(format!("wire {} ({}): {}", t.id, t.config_path, e));
            continue;
        }
        t.wired = true;
        updated.push(t);
    }
    if !target.is_empty() && !matched {
        return Err(ProwlError::new(format!("unknown tool {:?}", target)));
    }
    if !failed.is_empty() {
        return Err(ProwlError::new(failed.join("\n")));
    }
    Ok(updated)
}

/// UnwireTools removes Prowl's MCP registration from the specified tool (or all
/// tools).
pub fn unwire_tools(target: &str) -> Result<Vec<ToolWireTarget>> {
    let tools = tool_status();
    let mut updated: Vec<ToolWireTarget> = Vec::new();
    let mut matched = false;
    // one tool's broken settings must not keep the others out
    let mut failed: Vec<String> = Vec::new();
    for mut t in tools {
        if !target.is_empty() && t.id != target {
            continue;
        }
        matched = true;
        if let Err(e) = write_tool_wire(&t, false) {
            failed.push(format!("unwire {} ({}): {}", t.id, t.config_path, e));
            continue;
        }
        t.wired = false;
        updated.push(t);
    }
    if !target.is_empty() && !matched {
        return Err(ProwlError::new(format!("unknown tool {:?}", target)));
    }
    if !failed.is_empty() {
        return Err(ProwlError::new(failed.join("\n")));
    }
    Ok(updated)
}

fn is_tool_wired(t: &ToolWireTarget) -> bool {
    let b = match fs::read(&t.config_path) {
        Ok(b) => b,
        Err(_) => return false,
    };
    if t.format == "codex-toml" {
        return String::from_utf8_lossy(&b).contains("[mcp_servers.prowl]");
    }
    let root: Value = match serde_json::from_slice(&b) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let root = match root.as_object() {
        Some(m) => m,
        None => return false,
    };
    let key = json_section_key(&t.format);
    let sec = match root.get(key).and_then(Value::as_object) {
        Some(m) => m,
        None => return false,
    };
    sec.contains_key("prowl")
}

fn json_section_key(format: &str) -> &'static str {
    match format {
        "opencode-mcp" => "mcp",
        "zed-context" => "context_servers",
        _ => "mcpServers",
    }
}

fn config_parent(path: &str) -> PathBuf {
    match Path::new(path).parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// The file earlier versions wrote for a tool that now reads another one.
fn old_config_path(id: &str) -> Option<String> {
    match id {
        "antigravity" => Some(join_path(
            &home_dir(),
            &[".gemini", "antigravity", "mcp_config.json"],
        )),
        _ => None,
    }
}

fn write_tool_wire(t: &ToolWireTarget, enable: bool) -> Result<()> {
    if t.format == "codex-toml" {
        return write_codex_toml(&t.config_path, enable);
    }
    // The old file goes first, in case it is a link to the new one. A fault in
    // it is reported, but does not stop the new one from being written.
    let old = match old_config_path(&t.id) {
        Some(p) => write_json_wire(&p, &t.format, false)
            .map_err(|e| ProwlError::new(format!("old settings {}: {}", p, e))),
        None => Ok(()),
    };
    write_json_wire(&t.config_path, &t.format, enable)?;
    old
}

fn write_json_wire(path: &str, format: &str, enable: bool) -> Result<()> {
    if !enable {
        if let Err(e) = fs::metadata(path) {
            if e.kind() == std::io::ErrorKind::NotFound {
                return Ok(());
            }
        }
    }
    mkdir_all_mode(&config_parent(path), 0o755)?;

    let mut root: Map<String, Value> = Map::new();
    match fs::read(path) {
        Ok(b) if b.trim_ascii().is_empty() => {}
        Ok(b) => {
            root = serde_json::from_slice::<Map<String, Value>>(&b)
                .map_err(|e| ProwlError::new(format!("parse existing json: {}", e)))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        // Settings that cannot be read are not settings to replace.
        Err(e) => return Err(e.into()),
    }

    let sec_key = json_section_key(format);
    let mut sec = match root.get(sec_key) {
        Some(Value::Object(m)) => m.clone(),
        _ => {
            if !enable {
                return Ok(());
            }
            Map::new()
        }
    };

    if enable {
        sec.insert("prowl".to_string(), prowl_entry_for_format(format));
        root.insert(sec_key.to_string(), Value::Object(sec));
    } else {
        if sec.remove("prowl").is_none() {
            return Ok(());
        }
        root.insert(sec_key.to_string(), Value::Object(sec));
    }

    let mut out = marshal_indent(&Value::Object(root)).into_bytes();
    out.push(b'\n');
    write_file_mode(Path::new(path), &out, 0o644)?;
    Ok(())
}

fn prowl_entry_for_format(format: &str) -> Value {
    match format {
        "opencode-mcp" => json!({
            "type": "local",
            "command": ["toren-prowl", "mcp", "--root", "."],
            "enabled": true,
        }),
        "zed-context" => json!({
            "source": "custom",
            "command": {
                "path": "toren-prowl",
                "args": ["mcp", "--root", "."],
            },
        }),
        _ => json!({
            "command": "toren-prowl",
            "args": ["mcp", "--root", "."],
        }),
    }
}

const CODEX_BLOCK: &str =
    "\n[mcp_servers.prowl]\ncommand = \"toren-prowl\"\nargs = [\"mcp\", \"--root\", \".\"]\n";

fn write_codex_toml(path: &str, enable: bool) -> Result<()> {
    let (exists, content) = match fs::read(path) {
        Ok(b) => (true, String::from_utf8_lossy(&b).into_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (false, String::new()),
        Err(e) => return Err(e.into()),
    };
    let cleaned = remove_codex_prowl_block(&content);
    if !enable {
        if !exists || cleaned == content {
            return Ok(());
        }
        write_file_mode(Path::new(path), cleaned.as_bytes(), 0o644)?;
        return Ok(());
    }
    mkdir_all_mode(&config_parent(path), 0o755)?;
    let mut cleaned = cleaned;
    if !cleaned.is_empty() && !cleaned.ends_with('\n') {
        cleaned.push('\n');
    }
    let combined = format!("{}{}", cleaned, CODEX_BLOCK);
    let result = combined.trim_start_matches('\n');
    write_file_mode(Path::new(path), result.as_bytes(), 0o644)?;
    Ok(())
}

fn remove_codex_prowl_block(s: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut skipping = false;
    for line in s.split('\n') {
        let trimmed = line.trim();
        // Its sub-tables go too: [mcp_servers.prowl.env] alone is a server with no
        // command, and Codex refuses to start on that.
        if trimmed.starts_with("[mcp_servers.prowl]") || trimmed.starts_with("[mcp_servers.prowl.")
        {
            skipping = true;
            continue;
        }
        if skipping && trimmed.starts_with('[') {
            skipping = false;
        }
        if !skipping {
            out.push(line);
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock_env;
    use std::os::unix::fs::PermissionsExt;

    struct TempHome {
        path: PathBuf,
        old_home: Option<std::ffi::OsString>,
        old_xdg: Option<std::ffi::OsString>,
        old_path: Option<std::ffi::OsString>,
    }

    impl TempHome {
        fn new(name: &str) -> Self {
            let path = env::temp_dir().join(format!(
                "toren-prowl-wire-{}-{}-{}",
                std::process::id(),
                name,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&path).unwrap();
            let old_home = env::var_os("HOME");
            let old_xdg = env::var_os("XDG_CONFIG_HOME");
            let old_path = env::var_os("PATH");
            env::set_var("HOME", &path);
            env::set_var("XDG_CONFIG_HOME", path.join(".config"));
            Self {
                path,
                old_home,
                old_xdg,
                old_path,
            }
        }
    }

    impl Drop for TempHome {
        fn drop(&mut self) {
            match &self.old_home {
                Some(v) => env::set_var("HOME", v),
                None => env::remove_var("HOME"),
            }
            match &self.old_xdg {
                Some(v) => env::set_var("XDG_CONFIG_HOME", v),
                None => env::remove_var("XDG_CONFIG_HOME"),
            }
            match &self.old_path {
                Some(v) => env::set_var("PATH", v),
                None => env::remove_var("PATH"),
            }
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn unwire_leaves_other_settings_as_they_were() {
        let _guard = lock_env();
        let home = TempHome::new("untouched");
        env::set_var("PATH", "");
        let claude = home.path.join(".claude.json");
        let text = "{\"z\":1,  \"mcpServers\":{}}";
        fs::write(&claude, text).unwrap();
        unwire_tools("claude").unwrap();
        assert_eq!(fs::read_to_string(&claude).unwrap(), text);

        assert_eq!(
            remove_codex_prowl_block(
                "a = 1\n[mcp_servers.prowl] # mine\ncommand = \"x\"\n[mcp_servers.prowl.env]\nA = \"b\"\n[other]\nb = 2\n"
            ),
            "a = 1\n[other]\nb = 2\n"
        );
    }

    #[test]
    fn wire_and_unwire_all_tools() {
        let _guard = lock_env();
        let home = TempHome::new("all");
        env::set_var("PATH", "");

        let claude_path = home.path.join(".claude.json");
        fs::write(
            &claude_path,
            r#"{"theme":"dark","mcpServers":{"other":{"command":"echo"}}}"#,
        )
        .unwrap();

        let wired = wire_tools("", false).unwrap();
        assert_eq!(wired.len(), supported_tools().len());
        assert!(wired.iter().all(|t| t.wired));

        let claude: Value = serde_json::from_slice(&fs::read(&claude_path).unwrap()).unwrap();
        assert_eq!(claude["theme"], "dark");
        let servers = claude["mcpServers"].as_object().unwrap();
        assert!(servers.contains_key("prowl"));
        assert!(servers.contains_key("other"));
        assert_eq!(
            servers["prowl"],
            json!({
                "command": "toren-prowl",
                "args": ["mcp", "--root", "."]
            })
        );

        // OpenCode uses "mcp" and its own entry shape.
        let oc: Value = serde_json::from_slice(
            &fs::read(home.path.join(".config/opencode/opencode.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            oc["mcp"]["prowl"],
            json!({
                "type": "local",
                "command": ["toren-prowl", "mcp", "--root", "."],
                "enabled": true
            })
        );

        // Zed uses context_servers and its source/custom entry shape.
        let zed: Value =
            serde_json::from_slice(&fs::read(home.path.join(".config/zed/settings.json")).unwrap())
                .unwrap();
        assert_eq!(
            zed["context_servers"]["prowl"],
            json!({
                "source": "custom",
                "command": {
                    "path": "toren-prowl",
                    "args": ["mcp", "--root", "."]
                }
            })
        );

        // Claude, Gemini, etc. use mcpServers.
        for rel in [
            ".gemini/settings.json",
            ".gemini/config/mcp_config.json",
            ".cursor/mcp.json",
            ".codeium/windsurf/mcp_config.json",
        ] {
            let cfg: Value =
                serde_json::from_slice(&fs::read(home.path.join(rel)).unwrap()).unwrap();
            assert_eq!(
                cfg["mcpServers"]["prowl"],
                json!({"command": "toren-prowl", "args": ["mcp", "--root", "."]}),
                "{rel}"
            );
        }

        // Codex uses a TOML block.
        let codex = fs::read_to_string(home.path.join(".codex/config.toml")).unwrap();
        assert_eq!(
            codex,
            "[mcp_servers.prowl]\ncommand = \"toren-prowl\"\nargs = [\"mcp\", \"--root\", \".\"]\n"
        );

        // Pretty JSON ends with a newline.
        let raw = fs::read_to_string(&claude_path).unwrap();
        assert!(raw.ends_with("}\n"));
        assert!(raw.contains("\n  \"theme\": \"dark\""));

        // ToolStatus sees everything wired; installation false with empty PATH.
        let status = tool_status();
        assert!(status.iter().all(|t| t.wired && !t.installed));

        unwire_tools("").unwrap();
        let claude2: Value = serde_json::from_slice(&fs::read(&claude_path).unwrap()).unwrap();
        assert!(claude2["mcpServers"].get("prowl").is_none());
        assert!(claude2["mcpServers"].get("other").is_some());
        assert_eq!(claude2["theme"], "dark");
        let codex2 = fs::read_to_string(home.path.join(".codex/config.toml")).unwrap();
        assert!(!codex2.contains("[mcp_servers.prowl]"));
        let status2 = tool_status();
        assert!(status2.iter().all(|t| !t.wired));
    }

    #[test]
    fn merges_json_preserving_unrelated_keys() {
        let _guard = lock_env();
        let home = TempHome::new("merge");
        env::set_var("PATH", "");
        fs::create_dir_all(home.path.join(".cursor")).unwrap();
        fs::write(
            home.path.join(".cursor/mcp.json"),
            "{\n  \"zeta\": 1,\n  \"mcpServers\": {\"alpha\": {\"url\": \"http://x\"}}\n}\n",
        )
        .unwrap();

        let updated = wire_tools("cursor", false).unwrap();
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].id, "cursor");
        assert!(updated[0].wired);

        let cfg: Value =
            serde_json::from_slice(&fs::read(home.path.join(".cursor/mcp.json")).unwrap()).unwrap();
        assert_eq!(cfg["zeta"], 1);
        assert_eq!(cfg["mcpServers"]["alpha"]["url"], "http://x");
        assert_eq!(cfg["mcpServers"]["prowl"]["command"], "toren-prowl");

        // Unwire removes only prowl.
        unwire_tools("cursor").unwrap();
        let cfg: Value =
            serde_json::from_slice(&fs::read(home.path.join(".cursor/mcp.json")).unwrap()).unwrap();
        assert_eq!(cfg["zeta"], 1);
        assert!(cfg["mcpServers"].get("prowl").is_none());
        assert_eq!(cfg["mcpServers"]["alpha"]["url"], "http://x");
    }

    #[test]
    fn installed_detection_and_installed_filter() {
        let _guard = lock_env();
        let home = TempHome::new("installed");
        let bin = home.path.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let claude_bin = bin.join("claude");
        fs::write(&claude_bin, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&claude_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let agy = bin.join("agy");
        fs::write(&agy, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&agy, fs::Permissions::from_mode(0o755)).unwrap();
        // Not executable: should not count.
        let cursor = bin.join("cursor");
        fs::write(&cursor, "x").unwrap();
        fs::set_permissions(&cursor, fs::Permissions::from_mode(0o644)).unwrap();
        env::set_var("PATH", &bin);

        let status = tool_status();
        let claude = status.iter().find(|t| t.id == "claude").unwrap();
        assert!(claude.installed);
        let antigravity = status.iter().find(|t| t.id == "antigravity").unwrap();
        assert!(antigravity.installed);
        let cursor_status = status.iter().find(|t| t.id == "cursor").unwrap();
        assert!(!cursor_status.installed);

        let wired = wire_tools("", true).unwrap();
        assert_eq!(wired.len(), 2);
        assert!(wired.iter().all(|t| t.installed && t.wired));
        assert!(wired.iter().all(|t| t.id != "codex"));
        assert!(!home.path.join(".codex/config.toml").exists());

        // A specific uninstalled tool with --installed matches but writes nothing.
        let none = wire_tools("codex", true).unwrap();
        assert!(none.is_empty());
        assert!(!home.path.join(".codex/config.toml").exists());

        assert_eq!(
            wire_tools("nope", false).unwrap_err().to_string(),
            "unknown tool \"nope\""
        );
        assert_eq!(
            unwire_tools("nope").unwrap_err().to_string(),
            "unknown tool \"nope\""
        );
    }

    #[test]
    fn codex_toml_add_remove_preserves_sections() {
        let _guard = lock_env();
        let home = TempHome::new("codex");
        env::set_var("PATH", "");
        let codex_path = home.path.join(".codex/config.toml");
        fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
        fs::write(&codex_path, "model = \"o3\"\n\n[other]\nkey = \"value\"\n").unwrap();

        // Wiring adds a block after existing content.
        let wired = wire_tools("codex", false).unwrap();
        assert_eq!(wired.len(), 1);
        assert!(wired[0].wired);
        let body = fs::read_to_string(&codex_path).unwrap();
        assert!(body.starts_with("model = \"o3\"\n\n[other]\nkey = \"value\"\n"));
        assert!(body.contains(
            "[mcp_servers.prowl]\ncommand = \"toren-prowl\"\nargs = [\"mcp\", \"--root\", \".\"]\n"
        ));
        assert_eq!(body.matches("[mcp_servers.prowl]").count(), 1);

        // Re-wiring does not duplicate the block.
        wire_tools("codex", false).unwrap();
        let body2 = fs::read_to_string(&codex_path).unwrap();
        assert_eq!(body.matches("[mcp_servers.prowl]").count(), 1);
        assert_eq!(body, body2);

        unwire_tools("codex").unwrap();
        let body3 = fs::read_to_string(&codex_path).unwrap();
        assert!(!body3.contains("[mcp_servers.prowl]"));
        assert!(body3.contains("model = \"o3\""));
        assert!(body3.contains("[other]\nkey = \"value\""));

        // Removing a middle block stops at the next section.
        fs::write(
            &codex_path,
            "[a]\nx = 1\n\n[mcp_servers.prowl]\ncommand = \"toren-prowl\"\n\n[b]\ny = 2\n",
        )
        .unwrap();
        unwire_tools("codex").unwrap();
        let body4 = fs::read_to_string(&codex_path).unwrap();
        assert_eq!(body4, "[a]\nx = 1\n\n[b]\ny = 2\n");

        // Unwiring a nonexistent codex config does nothing.
        let _ = fs::remove_file(&codex_path);
        unwire_tools("codex").unwrap();
        assert!(!codex_path.exists());
    }

    #[test]
    fn unwire_missing_config_does_not_create_files() {
        let _guard = lock_env();
        let home = TempHome::new("missing");
        env::set_var("PATH", "");
        let res = unwire_tools("").unwrap();
        assert_eq!(res.len(), 8);
        assert!(res.iter().all(|t| !t.wired));
        assert!(!home.path.join(".claude.json").exists());
        assert!(!home.path.join(".config/opencode/opencode.json").exists());
        assert!(!home.path.join(".codex/config.toml").exists());
    }

    #[test]
    fn one_broken_config_does_not_stop_the_others() {
        let _guard = lock_env();
        let home = TempHome::new("broken-one");
        env::set_var("PATH", "");
        let wired = || tool_status().iter().filter(|t| t.wired).count();
        wire_tools("", false).unwrap();
        assert_eq!(wired(), 8);
        unwire_tools("").unwrap();
        fs::write(home.path.join(".claude.json"), "{not json").unwrap();
        let err = wire_tools("", false).unwrap_err().to_string();
        assert!(err.starts_with("wire claude ("), "{err}");
        assert_eq!(wired(), 7);
        unwire_tools("").unwrap_err();
        assert_eq!(wired(), 0);
    }

    #[test]
    fn invalid_json_config_is_an_error() {
        let _guard = lock_env();
        let home = TempHome::new("badjson");
        env::set_var("PATH", "");
        fs::write(home.path.join(".claude.json"), "{not json").unwrap();
        let err = wire_tools("claude", false).unwrap_err();
        let msg = err.to_string();
        assert!(msg.starts_with("wire claude ("), "{msg}");
        assert!(msg.contains("parse existing json:"), "{msg}");
        let err = unwire_tools("claude").unwrap_err().to_string();
        assert!(err.starts_with("unwire claude ("), "{err}");
        assert!(!fs::read_to_string(home.path.join(".claude.json"))
            .unwrap()
            .contains("prowl"));
    }

    const AGY: &str = ".gemini/config/mcp_config.json";
    const AGY_OLD: &str = ".gemini/antigravity/mcp_config.json";

    fn agy_home(name: &str, files: &[(&str, &str)]) -> TempHome {
        let home = TempHome::new(name);
        env::set_var("PATH", "");
        for (rel, text) in files {
            let path = home.path.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        home
    }

    fn read_json(home: &TempHome, rel: &str) -> Value {
        serde_json::from_slice(&fs::read(home.path.join(rel)).unwrap()).unwrap()
    }

    fn agy_wired() -> bool {
        let tools = tool_status();
        tools.iter().find(|t| t.id == "antigravity").unwrap().wired
    }

    #[test]
    fn antigravity_empty_file_is_no_servers() {
        let _guard = lock_env();
        for text in ["", " \n"] {
            let home = agy_home("agy-empty", &[(AGY, text)]);
            unwire_tools("antigravity").unwrap();
            assert_eq!(fs::read_to_string(home.path.join(AGY)).unwrap(), text);
            wire_tools("antigravity", false).unwrap();
            assert!(agy_wired());
            assert_eq!(
                read_json(&home, AGY)["mcpServers"]["prowl"]["command"],
                "toren-prowl"
            );
            // The old file is not made.
            assert!(!home.path.join(AGY_OLD).exists());
        }
    }

    #[test]
    fn antigravity_moves_from_the_old_file() {
        let _guard = lock_env();
        let old =
            r#"{"a":1,"mcpServers":{"prowl":{"command":"toren-prowl"},"mine":{"command":"x"}}}"#;
        let new = r#"{"b":2,"mcpServers":{"other":{"url":"http://x"}}}"#;
        let old_after = json!({"a": 1, "mcpServers": {"mine": {"command": "x"}}});

        let home = agy_home("agy-wire", &[(AGY_OLD, old), (AGY, new)]);
        // Antigravity does not read the old file, so it does not count.
        assert!(!agy_wired());
        wire_tools("antigravity", false).unwrap();
        assert!(agy_wired());
        assert_eq!(read_json(&home, AGY_OLD), old_after);
        let cfg = read_json(&home, AGY);
        assert_eq!(cfg["b"], 2);
        assert_eq!(cfg["mcpServers"]["other"]["url"], "http://x");
        unwire_tools("antigravity").unwrap();
        assert!(!agy_wired());
        assert_eq!(
            read_json(&home, AGY),
            serde_json::from_str::<Value>(new).unwrap()
        );
        drop(home);

        // Unwire clears the old file even when the new one was never written.
        let home = agy_home("agy-unwire", &[(AGY_OLD, old)]);
        unwire_tools("antigravity").unwrap();
        assert_eq!(read_json(&home, AGY_OLD), old_after);
        assert!(!home.path.join(AGY).exists());
    }

    #[test]
    fn antigravity_old_file_may_link_to_the_new_one() {
        let _guard = lock_env();
        let home = agy_home("agy-link", &[(AGY, "")]);
        let old = home.path.join(AGY_OLD);
        fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(home.path.join(AGY), &old).unwrap();
        wire_tools("antigravity", false).unwrap();
        assert!(agy_wired());
    }

    #[test]
    fn antigravity_invalid_json_is_left_alone() {
        let _guard = lock_env();
        let bad = "{not json";
        let home = agy_home("agy-bad", &[(AGY, bad)]);
        for res in [
            wire_tools("antigravity", false),
            unwire_tools("antigravity"),
        ] {
            let err = res.unwrap_err().to_string();
            assert!(err.contains(AGY) && err.contains("parse existing json:"));
        }
        assert_eq!(fs::read_to_string(home.path.join(AGY)).unwrap(), bad);
        assert!(!agy_wired());
        drop(home);

        // A broken old file is named, and the new one is written all the same.
        let home = agy_home("agy-bad-old", &[(AGY_OLD, bad)]);
        let err = wire_tools("antigravity", false).unwrap_err().to_string();
        assert!(err.contains(AGY_OLD), "{err}");
        assert_eq!(fs::read_to_string(home.path.join(AGY_OLD)).unwrap(), bad);
        assert!(agy_wired());
    }

    #[test]
    fn target_status_serialization_shape() {
        let _guard = lock_env();
        let _home = TempHome::new("shape");
        env::set_var("PATH", "");
        let tools = supported_tools();
        let value = serde_json::to_value(&tools[0]).unwrap();
        assert_eq!(
            value,
            json!({
                "id": "claude",
                "name": "Claude Code",
                "binaries": ["claude"],
                "installed": false,
                "config_path": format!("{}/.claude.json", _home.path.display()),
                "wired": false,
                "format": "json-mcpServers"
            })
        );
        let s = marshal_indent(&tools[0]);
        let order = [
            "\"id\"",
            "\"name\"",
            "\"binaries\"",
            "\"installed\"",
            "\"config_path\"",
            "\"wired\"",
            "\"format\"",
        ];
        let mut last = 0;
        for key in order {
            let idx = s.find(key).unwrap();
            assert!(idx >= last);
            last = idx;
        }
    }
}
