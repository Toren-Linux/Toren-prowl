//! Workspace search and file listing, with ripgrep and a plain-walk fallback.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::secrets::mask_secrets;
use crate::util::look_path;
use crate::workspace::{is_binary, is_skip_dir, Workspace, MAX_FILE_BYTES, SKIP_DIRS};
use crate::{ProwlError, Result};

/// Hit is one matching line, cited by path and line, its text masked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hit {
    pub path: String,
    pub line: i64,
    pub text: String,
}

/// SearchOptions shape a search. Query is literal unless Regex is set; a query
/// with no capital letter matches any case.
#[derive(Debug, Clone, Default)]
pub struct SearchOptions {
    pub query: String,
    pub regex: bool,
    pub glob: String,
    pub limit: i64,
}

const MAX_LINE_CHARS: usize = 300;

impl SearchOptions {
    fn effective_limit(&self) -> usize {
        if self.limit <= 0 {
            30
        } else if self.limit > 200 {
            200
        } else {
            self.limit as usize
        }
    }
}

impl Workspace {
    /// Search finds the query in the workspace, at the moment it is asked:
    /// there is no index to build or keep current. It uses ripgrep when it is
    /// installed (fast, and it honours .gitignore and skips hidden files), and
    /// a plain walk otherwise.
    pub fn search(&self, o: SearchOptions) -> Result<Vec<Hit>> {
        if o.query.trim().is_empty() {
            return Ok(Vec::new());
        }
        if let Some(rg) = look_path("rg") {
            return self.search_ripgrep(&rg, &o);
        }
        self.search_walk(&o)
    }

    fn search_ripgrep(&self, rg: &str, o: &SearchOptions) -> Result<Vec<Hit>> {
        let mut args: Vec<String> = vec![
            // A user's ripgrep settings could follow links out of the project.
            "--no-config".into(),
            "--json".into(),
            "--smart-case".into(),
            "--max-filesize".into(),
            MAX_FILE_BYTES.to_string(),
            "--max-columns".into(),
            "1000".into(),
            "--max-count".into(),
            "20".into(),
            "--sort".into(),
            "path".into(),
        ];
        push_globs(&mut args, &o.glob);
        if !o.regex {
            args.push("--fixed-strings".into());
        }
        args.push("--".into());
        args.push(o.query.clone());
        args.push(".".into());

        let mut child = Command::new(rg)
            .args(&args)
            .current_dir(&self.root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdout = match child.stdout.take() {
            Some(s) => s,
            None => return Ok(Vec::new()),
        };
        let mut stderr = match child.stderr.take() {
            Some(s) => s,
            None => return Ok(Vec::new()),
        };
        let stderr_thread = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
            buf
        });

        let mut hits: Vec<Hit> = Vec::new();
        let mut file = MaskedFile::default();
        let limit = o.effective_limit();
        let mut reader = std::io::BufReader::new(stdout);
        let mut buf: Vec<u8> = Vec::new();
        loop {
            if hits.len() >= limit {
                break;
            }
            buf.clear();
            let n = match std::io::BufRead::read_until(&mut reader, b'\n', &mut buf) {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 {
                break;
            }
            let ev: RgEvent = match serde_json::from_slice(&buf) {
                Ok(ev) => ev,
                Err(_) => continue,
            };
            if ev.kind != "match" {
                continue;
            }
            let path = ev
                .data
                .path
                .text
                .strip_prefix("./")
                .unwrap_or(&ev.data.path.text)
                .to_string();
            if file.path != path {
                file = MaskedFile::read(self, &path);
            }
            hits.push(file.hit(ev.data.line_number, &ev.data.lines.text));
        }
        drop(reader);
        let _ = child.kill();
        let status = child.wait();
        let stderr_bytes = stderr_thread.join().unwrap_or_default();

        if let Ok(status) = status {
            if !status.success() && hits.is_empty() {
                if status.code() == Some(1) {
                    return Ok(Vec::new());
                }
                let msg = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
                if !msg.is_empty() {
                    return Err(ProwlError::new(format!("prowl: search: {}", msg)));
                }
            }
        } else if hits.is_empty() {
            let msg = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
            if !msg.is_empty() {
                return Err(ProwlError::new(format!("prowl: search: {}", msg)));
            }
        }
        Ok(hits)
    }

    /// searchWalk is the fallback without ripgrep: a walk that skips hidden and
    /// generated folders, big and binary files.
    fn search_walk(&self, o: &SearchOptions) -> Result<Vec<Hit>> {
        let matcher = Matcher::new(o)?;
        let limit = o.effective_limit();
        let mut hits: Vec<Hit> = Vec::new();
        let root = Path::new(&self.root);
        walk_search(self, root, root, &o.glob, &matcher, limit, &mut hits);
        hits.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(hits)
    }

    /// Files lists workspace files (optionally matching a glob), the way the
    /// search sees them: ripgrep's file list when it is installed, a walk
    /// otherwise.
    pub fn files(&self, glob: &str, limit: i64) -> Result<Vec<String>> {
        let limit = if limit <= 0 || limit > 1000 {
            200
        } else {
            limit as usize
        };
        let mut files: Vec<String> = Vec::new();
        if let Some(rg) = look_path("rg") {
            let mut args: Vec<String> = vec!["--no-config".into(), "--files".into()];
            push_globs(&mut args, glob);
            let output = Command::new(rg)
                .args(&args)
                .current_dir(&self.root)
                .stdin(Stdio::null())
                .output();
            if let Ok(output) = output {
                let text = String::from_utf8_lossy(&output.stdout);
                for f in text.trim().split('\n') {
                    if !f.is_empty() {
                        files.push(f.strip_prefix("./").unwrap_or(f).to_string());
                    }
                }
            }
        } else {
            let root = Path::new(&self.root);
            walk_files(self, root, root, glob, &mut files);
        }
        files.sort();
        if files.len() > limit {
            files.truncate(limit);
        }
        Ok(files)
    }
}

#[derive(Deserialize, Default)]
struct RgEvent {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    data: RgData,
}

#[derive(Deserialize, Default)]
struct RgData {
    #[serde(default)]
    path: RgText,
    #[serde(default)]
    lines: RgText,
    #[serde(default)]
    line_number: i64,
}

#[derive(Deserialize, Default)]
struct RgText {
    #[serde(default)]
    text: String,
}

fn walk_search(
    ws: &Workspace,
    root: &Path,
    dir: &Path,
    glob: &str,
    matcher: &Matcher,
    limit: usize,
    hits: &mut Vec<Hit>,
) -> bool {
    let mut entries = match fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok()).collect::<Vec<_>>(),
        Err(_) => return false,
    };
    entries.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    for entry in entries {
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy().into_owned();
        let path = entry.path();
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if ft.is_dir() {
            if path != root && (is_skip_dir(&name) || name.starts_with('.')) {
                continue;
            }
            if walk_search(ws, root, &path, glob, matcher, limit, hits) {
                return true;
            }
            continue;
        }
        if !ft.is_file() || name.starts_with('.') {
            continue;
        }
        if !glob.is_empty() && !glob_match(glob, &name) {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if meta.len() > MAX_FILE_BYTES {
                continue;
            }
        } else {
            continue;
        }
        let raw = match fs::read(&path) {
            Ok(raw) => raw,
            Err(_) => continue,
        };
        if is_binary(&raw) {
            continue;
        }
        let text = match String::from_utf8(raw) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let rel = ws.rel(&path.to_string_lossy());
        let mut file: Option<MaskedFile> = None;
        for (i, line) in text.split('\n').enumerate() {
            if matcher.matches(line) {
                let file = file.get_or_insert_with(|| MaskedFile::new(&rel, &text));
                hits.push(file.hit((i + 1) as i64, line));
                if hits.len() >= limit {
                    return true;
                }
            }
        }
    }
    false
}

fn walk_files(ws: &Workspace, root: &Path, dir: &Path, glob: &str, files: &mut Vec<String>) {
    let mut entries = match fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok()).collect::<Vec<_>>(),
        Err(_) => return,
    };
    entries.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    for entry in entries {
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy().into_owned();
        let path = entry.path();
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if ft.is_dir() {
            if path != root && (is_skip_dir(&name) || name.starts_with('.')) {
                continue;
            }
            walk_files(ws, root, &path, glob, files);
            continue;
        }
        if name.starts_with('.') {
            continue;
        }
        if !glob.is_empty() && !glob_match(glob, &name) {
            continue;
        }
        files.push(ws.rel(&path.to_string_lossy()));
    }
}

enum Matcher {
    Regex(regex::Regex),
    LowerLiteral(String),
    Literal(String),
}

impl Matcher {
    fn new(o: &SearchOptions) -> Result<Matcher> {
        let smart_case = o.query.to_lowercase() == o.query;
        if o.regex {
            let expr = if smart_case {
                format!("(?i){}", o.query)
            } else {
                o.query.clone()
            };
            let re = regex::Regex::new(&expr).map_err(ProwlError::from)?;
            return Ok(Matcher::Regex(re));
        }
        if smart_case {
            return Ok(Matcher::LowerLiteral(o.query.to_lowercase()));
        }
        Ok(Matcher::Literal(o.query.clone()))
    }

    fn matches(&self, s: &str) -> bool {
        match self {
            Matcher::Regex(re) => re.is_match(s),
            Matcher::LowerLiteral(q) => s.to_lowercase().contains(q),
            Matcher::Literal(q) => s.contains(q),
        }
    }
}

/// The user's glob, then the folders and hidden files that stay out whatever it says:
/// for ripgrep the last glob that matches a path decides.
fn push_globs(args: &mut Vec<String>, glob: &str) {
    let skipped = SKIP_DIRS.iter().map(|d| format!("!{}/", d));
    let user = (!glob.is_empty()).then(|| glob.to_string());
    for g in user.into_iter().chain(skipped).chain(["!.*".to_string()]) {
        args.push("--glob".into());
        args.push(g);
    }
}

/// A file with hits, masked as a whole: a line from the middle of a private key does
/// not look like a secret by itself.
#[derive(Default)]
struct MaskedFile {
    path: String,
    lines: Vec<(String, String)>,
}

impl MaskedFile {
    fn new(path: &str, text: &str) -> Self {
        let (masked, _) = mask_secrets(text);
        let lines = text.split('\n').zip(masked.split('\n'));
        MaskedFile {
            path: path.to_string(),
            lines: lines.map(|(a, b)| (a.into(), b.into())).collect(),
        }
    }

    fn read(ws: &Workspace, path: &str) -> Self {
        let text = ws
            .resolve(path)
            .ok()
            .and_then(|p| fs::read_to_string(p).ok());
        Self::new(path, &text.unwrap_or_default())
    }

    /// The hit on LINE, whose text was TEXT when it was found; masked by itself when the
    /// file has changed since.
    fn hit(&self, line: i64, text: &str) -> Hit {
        let found = text.trim_end_matches(['\r', '\n']);
        let masked = usize::try_from(line - 1)
            .ok()
            .and_then(|i| self.lines.get(i))
            .filter(|(raw, _)| raw.trim_end_matches('\r') == found);
        make_hit(&self.path, line, masked.map_or(found, |(_, m)| m))
    }
}

fn make_hit(path: &str, line: i64, text: &str) -> Hit {
    let trimmed = text.trim_end_matches(|c| c == '\r' || c == '\n');
    let (masked, _) = mask_secrets(trimmed);
    let masked = if masked.len() > MAX_LINE_CHARS {
        let cut = String::from_utf8_lossy(&masked.as_bytes()[..MAX_LINE_CHARS]).into_owned();
        format!("{}…", cut)
    } else {
        masked
    };
    Hit {
        path: path.to_string(),
        line,
        text: masked,
    }
}

/// Format a search hit line the way the CLI and MCP tools do.
pub fn format_hits(hits: &[Hit]) -> String {
    let mut out = String::new();
    for h in hits {
        out.push_str(&format!("{}:{}: {}\n", h.path, h.line, h.text));
    }
    out
}

/// Go-compatible filepath.Match for basenames: `*`, `?`, character classes and
/// backslash escapes. Matching does not treat `/` specially.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let tokens = match parse_glob(pattern) {
        Ok(t) => t,
        Err(()) => return false,
    };
    let chars: Vec<char> = name.chars().collect();
    let mut memo = vec![vec![None; chars.len() + 1]; tokens.len() + 1];
    match_glob(&tokens, &chars, 0, 0, &mut memo)
}

/// Alias matching Go's filepath.Match name.
pub fn filepath_match(pattern: &str, name: &str) -> bool {
    glob_match(pattern, name)
}

#[derive(Clone, Debug)]
enum GlobToken {
    Star,
    Any,
    Lit(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

fn parse_class_char(chars: &[char], i: &mut usize) -> std::result::Result<char, ()> {
    if *i >= chars.len() {
        return Err(());
    }
    let c = chars[*i];
    if c == '-' || c == ']' {
        return Err(());
    }
    if c == '\\' {
        *i += 1;
        if *i >= chars.len() {
            return Err(());
        }
        let escaped = chars[*i];
        *i += 1;
        return Ok(escaped);
    }
    *i += 1;
    Ok(c)
}

fn parse_glob(pattern: &str) -> std::result::Result<Vec<GlobToken>, ()> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    let mut tokens = Vec::new();
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if !matches!(tokens.last(), Some(GlobToken::Star)) {
                    tokens.push(GlobToken::Star);
                }
                i += 1;
            }
            '?' => {
                tokens.push(GlobToken::Any);
                i += 1;
            }
            '\\' => {
                if i + 1 >= chars.len() {
                    return Err(());
                }
                tokens.push(GlobToken::Lit(chars[i + 1]));
                i += 2;
            }
            '[' => {
                i += 1;
                let mut negated = false;
                if i < chars.len() && chars[i] == '^' {
                    negated = true;
                    i += 1;
                }
                let mut ranges: Vec<(char, char)> = Vec::new();
                loop {
                    if i >= chars.len() {
                        return Err(());
                    }
                    if chars[i] == ']' && !ranges.is_empty() {
                        i += 1;
                        break;
                    }
                    let lo = parse_class_char(&chars, &mut i)?;
                    let mut hi = lo;
                    if i < chars.len() && chars[i] == '-' {
                        i += 1;
                        hi = parse_class_char(&chars, &mut i)?;
                    }
                    ranges.push((lo, hi));
                }
                tokens.push(GlobToken::Class { negated, ranges });
            }
            c => {
                tokens.push(GlobToken::Lit(c));
                i += 1;
            }
        }
    }
    Ok(tokens)
}

fn match_glob(
    tokens: &[GlobToken],
    chars: &[char],
    ti: usize,
    ni: usize,
    memo: &mut [Vec<Option<bool>>],
) -> bool {
    if let Some(v) = memo[ti][ni] {
        return v;
    }
    let result = if ti == tokens.len() {
        ni == chars.len()
    } else {
        match &tokens[ti] {
            GlobToken::Star => {
                match_glob(tokens, chars, ti + 1, ni, memo)
                    || (ni < chars.len() && match_glob(tokens, chars, ti, ni + 1, memo))
            }
            GlobToken::Any => ni < chars.len() && match_glob(tokens, chars, ti + 1, ni + 1, memo),
            GlobToken::Lit(c) => {
                ni < chars.len()
                    && chars[ni] == *c
                    && match_glob(tokens, chars, ti + 1, ni + 1, memo)
            }
            GlobToken::Class { negated, ranges } => {
                if ni >= chars.len() {
                    false
                } else {
                    let c = chars[ni];
                    let mut matched = false;
                    for &(lo, hi) in ranges {
                        if lo <= c && c <= hi {
                            matched = true;
                            break;
                        }
                    }
                    if matched == *negated {
                        false
                    } else {
                        match_glob(tokens, chars, ti + 1, ni + 1, memo)
                    }
                }
            }
        }
    };
    memo[ti][ni] = Some(result);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::marshal_indent;

    #[test]
    fn glob_matches_go_semantics() {
        assert!(glob_match("*.go", "main.go"));
        assert!(!glob_match("*.go", "main.rs"));
        assert!(glob_match("main.?o", "main.go"));
        assert!(!glob_match("main.?", "main.go"));
        assert!(glob_match("[a-z]ain.go", "main.go"));
        assert!(!glob_match("[^a-z]ain.go", "main.go"));
        assert!(glob_match("[^0-9]ain.go", "main.go"));
        assert!(glob_match(r"\*.go", "*.go"));
        assert!(!glob_match(r"\*.go", "main.go"));
        assert!(glob_match(r"a\?c", "a?c"));
        assert!(glob_match("[a-c]", "b"));
        assert!(glob_match("[\\]]", "]"));
        assert!(glob_match("[a-]", "x") == false);
        assert!(glob_match("*", "anything"));
        assert!(glob_match("", ""));
        assert!(!glob_match("", "x"));
        assert!(glob_match("*a*b", "xxaxxb"));
        assert!(!glob_match("a*b", "ac"));
        // malformed patterns never match
        assert!(!glob_match("[", "["));
        assert!(!glob_match("[abc", "a"));
        assert!(!glob_match("\\", "\\"));
        assert!(!glob_match("[z-a]", "m"));
        // no slash special-casing
        assert!(glob_match("*", "a/b"));
    }

    #[test]
    fn search_options_limit_bounds() {
        let o = SearchOptions::default();
        assert_eq!(o.effective_limit(), 30);
        let o = SearchOptions {
            limit: 500,
            ..Default::default()
        };
        assert_eq!(o.effective_limit(), 200);
        let o = SearchOptions {
            limit: 5,
            ..Default::default()
        };
        assert_eq!(o.effective_limit(), 5);
    }

    #[test]
    fn make_hit_trims_and_truncates() {
        let h = make_hit("p", 1, "hello\r\n");
        assert_eq!(h.text, "hello");
        let long = "a".repeat(400);
        let h = make_hit("p", 1, &long);
        assert_eq!(h.text.chars().count(), 301);
        assert!(h.text.ends_with('…'));
    }

    #[test]
    fn hits_inside_a_key_are_masked_and_hidden_files_stay_out() {
        let root = std::env::temp_dir().join(format!("toren-prowl-hits-{}", std::process::id()));
        fs::create_dir_all(root.join("node_modules")).unwrap();
        let body = "QUJDREVGR0hJSktMTU5PUA==";
        let key =
            format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\nneedle\n");
        fs::write(root.join("id.pem"), key).unwrap();
        fs::write(root.join(".env"), "needle\n").unwrap();
        fs::write(root.join("node_modules/a.js"), "needle\n").unwrap();
        let ws = Workspace::open(&root).unwrap();
        let opts = |query: &str, glob: &str| SearchOptions {
            query: query.into(),
            glob: glob.into(),
            ..Default::default()
        };

        let walked = ws.search_walk(&opts("QUJDREVG", "")).unwrap();
        assert_eq!(walked.len(), 1);
        assert!(!walked[0].text.contains(body));
        assert_eq!(ws.search_walk(&opts("needle", "")).unwrap()[0].line, 4);
        if let Some(rg) = look_path("rg") {
            assert_eq!(
                ws.search_ripgrep(&rg, &opts("QUJDREVG", "")).unwrap(),
                walked
            );
            let hits = ws.search_ripgrep(&rg, &opts("needle", "")).unwrap();
            assert_eq!((hits.len(), hits[0].text.as_str()), (1, "needle"));
            for glob in [".env", "*.js", "node_modules/**"] {
                let hits = ws.search_ripgrep(&rg, &opts("needle", glob)).unwrap();
                assert!(hits.is_empty(), "{glob}: {hits:?}");
            }
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn json_hit_shape_and_order() {
        let hits = vec![Hit {
            path: "a.rs".into(),
            line: 2,
            text: "x".into(),
        }];
        let s = marshal_indent(&hits);
        assert_eq!(
            s,
            "[\n  {\n    \"path\": \"a.rs\",\n    \"line\": 2,\n    \"text\": \"x\"\n  }\n]"
        );
    }
}
