//! Command-line interface, matching Go flag parsing and output formats.

use std::collections::HashMap;
use std::io::{Read, Write};

use crate::json::{marshal_indent, marshal_indent_nullable};
use crate::mcp::MCPServer;
use crate::search::SearchOptions;
use crate::wire::{tool_status, unwire_tools, wire_tools};
use crate::workspace::open_workspace;
use crate::VERSION;

/// Version is prowl's version.
pub const VERSION_STR: &str = VERSION;

/// Usage text printed by `toren-prowl`, `help`, `-h` and `--help`.
pub const CLI_USAGE: &str = r#"toren-prowl: project search for AI coding tools, with secrets masked

Usage:
  toren-prowl mcp    [--root .]                         Serve search over MCP stdio (started by a coding tool)
  toren-prowl search [--root .] [--regex] [--glob G] [--limit N] <query>
                                                        Search the project, cited as path:line
  toren-prowl read   [--root .] <path> [start [end]]    Print a line range with secrets masked
  toren-prowl files  [--root .] [--glob G]              List the project's files
  toren-prowl wire   [tool | --installed | --all]       Register prowl in coding tools (Claude Code, OpenCode,
                                                        Codex, Gemini CLI, Antigravity, Cursor, Windsurf, Zed)
  toren-prowl unwire [tool]                             Remove prowl from coding tools
  toren-prowl status                                    Show detected coding tools and whether prowl is wired
  toren-prowl version

Nothing runs in the background: a coding tool starts "toren-prowl mcp" when it
needs it and stops it with itself. There is no index, no database, no server.
"#;

/// Run executes the prowl CLI subcommand.
pub fn run(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    run_with_io(args, &mut lock, stdout, stderr)
}

/// Run with an explicit input reader (useful for tests and embedding).
pub fn run_with_io(
    args: &[String],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if args.is_empty() {
        let _ = write!(stdout, "{}", CLI_USAGE);
        return 2;
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    match sub {
        "mcp" => run_mcp(rest, stdin, stdout, stderr),
        "search" => run_search(rest, stdout, stderr),
        "read" => run_read(rest, stdout, stderr),
        "files" => run_files(rest, stdout, stderr),
        "wire" => run_wire(rest, stdout, stderr),
        "unwire" => run_unwire(rest, stdout, stderr),
        "status" => run_status(stdout),
        "version" | "--version" => {
            let _ = writeln!(stdout, "toren-prowl {}", VERSION);
            0
        }
        "-h" | "--help" | "help" => {
            let _ = write!(stdout, "{}", CLI_USAGE);
            0
        }
        _ => {
            let _ = write!(
                stderr,
                "prowl: unknown subcommand {:?}\n\n{}",
                sub, CLI_USAGE
            );
            2
        }
    }
}

fn run_mcp(
    args: &[String],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let defs = vec![str_flag("root", "project directory", ".")];
    let parsed = match parse_flags("mcp", &defs, args, stderr) {
        Some(p) => p,
        None => return 2,
    };
    let ws = match open_workspace(parsed.str_value("root")) {
        Ok(ws) => ws,
        Err(e) => {
            let _ = writeln!(stderr, "prowl mcp: {}", e);
            return 1;
        }
    };
    let server = MCPServer::new(&ws);
    if let Err(e) = server.serve(&mut *stdin, &mut *stdout) {
        let _ = writeln!(stderr, "prowl mcp: {}", e);
        return 1;
    }
    0
}

fn run_search(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let defs = vec![
        str_flag("root", "project directory", "."),
        bool_flag("regex", "treat the query as a regular expression"),
        str_flag("glob", "only files matching this glob", ""),
        int_flag("limit", "max results", 30),
        bool_flag("json", "print JSON"),
    ];
    let parsed = match parse_flags("search", &defs, args, stderr) {
        Some(p) => p,
        None => return 2,
    };
    if parsed.positional.is_empty() {
        let _ = writeln!(stderr, "prowl search: needs a query");
        return 2;
    }
    let ws = match open_workspace(parsed.str_value("root")) {
        Ok(ws) => ws,
        Err(e) => {
            let _ = writeln!(stderr, "prowl search: {}", e);
            return 1;
        }
    };
    let query = parsed.positional.join(" ");
    let hits = match ws.search(SearchOptions {
        query,
        regex: parsed.bool_value("regex"),
        glob: parsed.str_value("glob").to_string(),
        limit: parsed.int_value("limit"),
    }) {
        Ok(h) => h,
        Err(e) => {
            let _ = writeln!(stderr, "prowl search: {}", e);
            return 1;
        }
    };
    if parsed.bool_value("json") {
        let _ = writeln!(stdout, "{}", marshal_indent_nullable(&hits));
        return 0;
    }
    for h in &hits {
        let _ = writeln!(stdout, "{}:{}: {}", h.path, h.line, h.text);
    }
    0
}

fn run_read(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let defs = vec![str_flag("root", "project directory", ".")];
    let parsed = match parse_flags("read", &defs, args, stderr) {
        Some(p) => p,
        None => return 2,
    };
    if parsed.positional.is_empty() {
        let _ = writeln!(stderr, "prowl read: needs a path");
        return 2;
    }
    let ws = match open_workspace(parsed.str_value("root")) {
        Ok(ws) => ws,
        Err(e) => {
            let _ = writeln!(stderr, "prowl read: {}", e);
            return 1;
        }
    };
    let mut start: i64 = 1;
    let mut end: i64 = 0;
    if parsed.positional.len() > 1 {
        start = go_atoi_lenient(&parsed.positional[1]);
    }
    if parsed.positional.len() > 2 {
        end = go_atoi_lenient(&parsed.positional[2]);
    }
    match ws.read_range(&parsed.positional[0], start, end) {
        Ok(txt) => {
            let _ = write!(stdout, "{}", txt);
            0
        }
        Err(e) => {
            let _ = writeln!(stderr, "prowl read: {}", e);
            1
        }
    }
}

fn run_files(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let defs = vec![
        str_flag("root", "project directory", "."),
        str_flag("glob", "only files matching this glob", ""),
        int_flag("limit", "max files", 200),
    ];
    let parsed = match parse_flags("files", &defs, args, stderr) {
        Some(p) => p,
        None => return 2,
    };
    let ws = match open_workspace(parsed.str_value("root")) {
        Ok(ws) => ws,
        Err(e) => {
            let _ = writeln!(stderr, "prowl files: {}", e);
            return 1;
        }
    };
    match ws.files(parsed.str_value("glob"), parsed.int_value("limit")) {
        Ok(files) => {
            for f in files {
                let _ = writeln!(stdout, "{}", f);
            }
            0
        }
        Err(e) => {
            let _ = writeln!(stderr, "prowl files: {}", e);
            1
        }
    }
}

fn run_wire(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let mut target = String::new();
    let mut only_installed = false;
    for a in args {
        match a.as_str() {
            "--installed" => only_installed = true,
            "--all" => only_installed = false,
            _ => target = a.clone(),
        }
    }
    match wire_tools(&target, only_installed) {
        Ok(updated) => {
            let _ = writeln!(stdout, "{}", marshal_indent_nullable(&updated));
            0
        }
        Err(e) => {
            let _ = writeln!(stderr, "prowl wire: {}", e);
            1
        }
    }
}

fn run_unwire(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let target = args.first().cloned().unwrap_or_default();
    match unwire_tools(&target) {
        Ok(updated) => {
            let _ = writeln!(stdout, "{}", marshal_indent_nullable(&updated));
            0
        }
        Err(e) => {
            let _ = writeln!(stderr, "prowl unwire: {}", e);
            1
        }
    }
}

fn run_status(stdout: &mut dyn Write) -> i32 {
    let _ = writeln!(stdout, "{}", marshal_indent(&tool_status()));
    0
}

fn go_atoi_lenient(s: &str) -> i64 {
    s.parse::<i64>().unwrap_or(0)
}

// ---- Go flag.FlagSet-compatible parser -------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlagKind {
    Bool,
    Str,
    Int,
}

#[derive(Debug, Clone, Copy)]
struct FlagDef {
    name: &'static str,
    kind: FlagKind,
    usage: &'static str,
    default: &'static str,
}

fn bool_flag(name: &'static str, usage: &'static str) -> FlagDef {
    FlagDef {
        name,
        kind: FlagKind::Bool,
        usage,
        default: "false",
    }
}

fn str_flag(name: &'static str, usage: &'static str, default: &'static str) -> FlagDef {
    FlagDef {
        name,
        kind: FlagKind::Str,
        usage,
        default,
    }
}

fn int_flag(name: &'static str, usage: &'static str, default: i64) -> FlagDef {
    FlagDef {
        name,
        kind: FlagKind::Int,
        usage,
        default: match default {
            30 => "30",
            200 => "200",
            0 => "0",
            _ => "0",
        },
    }
}

#[derive(Debug, Clone)]
enum FlagValue {
    Bool(bool),
    Str(String),
    Int(i64),
}

struct ParsedFlags {
    values: HashMap<&'static str, FlagValue>,
    positional: Vec<String>,
}

impl ParsedFlags {
    fn bool_value(&self, name: &str) -> bool {
        match self.values.get(name) {
            Some(FlagValue::Bool(b)) => *b,
            _ => false,
        }
    }

    fn str_value(&self, name: &str) -> &str {
        match self.values.get(name) {
            Some(FlagValue::Str(s)) => s.as_str(),
            _ => "",
        }
    }

    fn int_value(&self, name: &str) -> i64 {
        match self.values.get(name) {
            Some(FlagValue::Int(v)) => *v,
            _ => 0,
        }
    }
}

fn print_flag_usage(fs_name: &str, defs: &[FlagDef], out: &mut dyn Write) {
    let mut sorted: Vec<&FlagDef> = defs.iter().collect();
    sorted.sort_by_key(|d| d.name);
    let _ = writeln!(out, "Usage of {}:", fs_name);
    for d in sorted {
        let typ = match d.kind {
            FlagKind::Bool => "",
            FlagKind::Str => " string",
            FlagKind::Int => " int",
        };
        let _ = write!(out, "  -{}{}\n    \t{}", d.name, typ, d.usage);
        match d.kind {
            FlagKind::Bool => {
                if d.default == "true" {
                    let _ = write!(out, " (default true)");
                }
            }
            FlagKind::Str => {
                if !d.default.is_empty() {
                    let _ = write!(out, " (default {:?})", d.default);
                }
            }
            FlagKind::Int => {
                if d.default != "0" {
                    let _ = write!(out, " (default {})", d.default);
                }
            }
        }
        let _ = writeln!(out);
    }
}

fn flag_fail(
    fs_name: &str,
    defs: &[FlagDef],
    stderr: &mut dyn Write,
    message: &str,
) -> Option<ParsedFlags> {
    let _ = writeln!(stderr, "{}", message);
    print_flag_usage(fs_name, defs, stderr);
    None
}

fn parse_flags(
    fs_name: &str,
    defs: &[FlagDef],
    args: &[String],
    stderr: &mut dyn Write,
) -> Option<ParsedFlags> {
    let mut values: HashMap<&'static str, FlagValue> = HashMap::new();
    for d in defs {
        let v = match d.kind {
            FlagKind::Bool => FlagValue::Bool(d.default == "true"),
            FlagKind::Str => FlagValue::Str(d.default.to_string()),
            FlagKind::Int => FlagValue::Int(d.default.parse::<i64>().unwrap_or(0)),
        };
        values.insert(d.name, v);
    }
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            positional.extend(args[i + 1..].iter().cloned());
            break;
        }
        if a.len() < 2 || !a.starts_with('-') {
            positional.extend(args[i..].iter().cloned());
            break;
        }
        let rest = if let Some(r) = a.strip_prefix("--") {
            r
        } else {
            &a[1..]
        };
        if rest.is_empty() || rest.starts_with('-') || rest.starts_with('=') {
            let _ = writeln!(stderr, "bad flag syntax: {}", a);
            print_flag_usage(fs_name, defs, stderr);
            return None;
        }
        let (name, has_value, value) = match rest.find('=') {
            Some(pos) => (&rest[..pos], true, rest[pos + 1..].to_string()),
            None => (rest, false, String::new()),
        };
        let def = match defs.iter().find(|d| d.name == name) {
            Some(d) => *d,
            None => {
                if name == "help" || name == "h" {
                    print_flag_usage(fs_name, defs, stderr);
                    return None;
                }
                return flag_fail(
                    fs_name,
                    defs,
                    stderr,
                    &format!("flag provided but not defined: -{}", name),
                );
            }
        };
        match def.kind {
            FlagKind::Bool => {
                if !has_value {
                    values.insert(def.name, FlagValue::Bool(true));
                } else {
                    match crate::util::parse_bool(&value) {
                        Some(b) => {
                            values.insert(def.name, FlagValue::Bool(b));
                        }
                        None => {
                            return flag_fail(
                                fs_name,
                                defs,
                                stderr,
                                &format!(
                                    "invalid boolean value {:?} for -{}: parse error",
                                    value, def.name
                                ),
                            );
                        }
                    }
                }
            }
            FlagKind::Str => {
                let v = if has_value {
                    value
                } else {
                    if i + 1 >= args.len() {
                        return flag_fail(
                            fs_name,
                            defs,
                            stderr,
                            &format!("flag needs an argument: -{}", def.name),
                        );
                    }
                    i += 1;
                    args[i].clone()
                };
                values.insert(def.name, FlagValue::Str(v));
            }
            FlagKind::Int => {
                let v = if has_value {
                    value
                } else {
                    if i + 1 >= args.len() {
                        return flag_fail(
                            fs_name,
                            defs,
                            stderr,
                            &format!("flag needs an argument: -{}", def.name),
                        );
                    }
                    i += 1;
                    args[i].clone()
                };
                match parse_go_int(&v) {
                    Ok(n) => {
                        values.insert(def.name, FlagValue::Int(n));
                    }
                    Err(msg) => {
                        return flag_fail(
                            fs_name,
                            defs,
                            stderr,
                            &format!("invalid value {:?} for flag -{}: {}", v, def.name, msg),
                        );
                    }
                }
            }
        }
        i += 1;
    }
    Some(ParsedFlags { values, positional })
}

fn parse_go_int(s: &str) -> std::result::Result<i64, &'static str> {
    match s.parse::<i64>() {
        Ok(v) => Ok(v),
        Err(e) => match e.kind() {
            std::num::IntErrorKind::PosOverflow | std::num::IntErrorKind::NegOverflow => {
                Err("value out of range")
            }
            _ => Err("parse error"),
        },
    }
}
