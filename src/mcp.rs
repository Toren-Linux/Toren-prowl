//! MCP stdio server for workspace search, reading and file listing.

use std::io::{BufRead, BufReader, Read, Write};

use serde::de::DeserializeOwned;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{json, Value};

use crate::json::marshal_compact;
use crate::search::{format_hits, SearchOptions};
use crate::workspace::Workspace;
use crate::Result;

/// MCPServer serves workspace search over MCP stdio. The coding tool starts it
/// and stops it; nothing runs or listens when no tool is using it.
pub struct MCPServer {
    ws: Workspace,
}

impl MCPServer {
    /// Construct an MCP stdio server for one workspace.
    pub fn new(ws: &Workspace) -> Self {
        MCPServer { ws: ws.clone() }
    }

    /// Serve reads newline-delimited JSON-RPC 2.0 requests from input and
    /// writes responses to output.
    pub fn serve<R: Read, W: Write>(&self, input: R, output: W) -> Result<()> {
        let mut reader = BufReader::new(input);
        let mut output = output;
        loop {
            let mut buf: Vec<u8> = Vec::new();
            let n = reader.read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            let line = match std::str::from_utf8(&buf) {
                Ok(s) => s.trim(),
                Err(_) => {
                    let resp = parse_error_response();
                    write_response(&mut output, &resp)?;
                    continue;
                }
            };
            if line.is_empty() {
                continue;
            }
            let req = match parse_request(line) {
                Ok(Some(req)) => req,
                Ok(None) => continue,
                Err(()) => {
                    let resp = parse_error_response();
                    write_response(&mut output, &resp)?;
                    continue;
                }
            };
            // Notifications have no ID and must not receive a response.
            if req.id.is_none() || matches!(req.id, Some(Value::Null)) {
                continue;
            }
            let resp = self.handle(req);
            write_response(&mut output, &resp)?;
        }
        Ok(())
    }

    /// The MCP tool definitions.
    pub fn tools(&self) -> Vec<McpTool> {
        vec![
            McpTool {
                name: "prowl_search".to_string(),
                description: "Search the project's files for text (or a regular expression) and return matching lines cited as path:line, with secrets masked. Matches any case unless the query has a capital letter.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Text to find"},
                        "regex": {"type": "boolean", "description": "Treat the query as a regular expression"},
                        "glob": {"type": "string", "description": "Only files matching this glob, e.g. *.go"},
                        "limit": {"type": "integer", "description": "Max results (default 30, max 200)"}
                    },
                    "required": ["query"]
                }),
            },
            McpTool {
                name: "prowl_read".to_string(),
                description: "Read a line range of a project file (at most 400 lines), numbered, with secrets masked.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "Project-relative file path"},
                        "start_line": {"type": "integer", "description": "1-based start line"},
                        "end_line": {"type": "integer", "description": "1-based end line (0 for the end)"}
                    },
                    "required": ["path"]
                }),
            },
            McpTool {
                name: "prowl_files".to_string(),
                description: "List the project's files (skipping .gitignored, hidden and generated ones), optionally matching a glob.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "glob": {"type": "string", "description": "e.g. *.qml"},
                        "limit": {"type": "integer", "description": "Max files (default 200, max 1000)"}
                    }
                }),
            },
        ]
    }

    fn handle(&self, req: RpcRequest) -> RpcResponse {
        let id = req.id.clone().unwrap_or(Value::Null);
        match req.method.as_str() {
            "initialize" => RpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(RpcResult::Other(json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "toren-prowl",
                        "version": crate::VERSION
                    }
                }))),
                error: None,
            },
            "ping" => RpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(RpcResult::Other(json!({}))),
                error: None,
            },
            "tools/list" => RpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(RpcResult::ToolsList(self.tools())),
                error: None,
            },
            "tools/call" => {
                let params_val = match req.params {
                    Some(v) => v,
                    None => {
                        return error_response(id, -32602, "invalid params");
                    }
                };
                let (name, arguments) = match parse_tool_params(&params_val) {
                    Ok(v) => v,
                    Err(()) => return error_response(id, -32602, "invalid params"),
                };
                let (text, is_err) = self.call_tool(&name, arguments.as_ref());
                RpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(RpcResult::Other(json!({
                        "content": [
                            {"type": "text", "text": text}
                        ],
                        "isError": is_err
                    }))),
                    error: None,
                }
            }
            other => error_response(id, -32601, &format!("method not found: {}", other)),
        }
    }

    fn call_tool(&self, name: &str, raw_args: Option<&Value>) -> (String, bool) {
        match name {
            "prowl_search" => {
                let args: SearchArgs = match parse_args(raw_args) {
                    Ok(a) => a,
                    Err(e) => return (e, true),
                };
                let hits = match self.ws.search(SearchOptions {
                    query: args.query.unwrap_or_default(),
                    regex: args.regex.unwrap_or(false),
                    glob: args.glob.unwrap_or_default(),
                    limit: args.limit.unwrap_or(0),
                }) {
                    Ok(h) => h,
                    Err(e) => return (e.to_string(), true),
                };
                if hits.is_empty() {
                    return ("no matches".to_string(), false);
                }
                (format_hits(&hits), false)
            }
            "prowl_read" => {
                let args: ReadArgs = match parse_args(raw_args) {
                    Ok(a) => a,
                    Err(e) => return (e, true),
                };
                match self.ws.read_range(
                    args.path.as_deref().unwrap_or(""),
                    args.start_line.unwrap_or(0),
                    args.end_line.unwrap_or(0),
                ) {
                    Ok(txt) => (txt, false),
                    Err(e) => (e.to_string(), true),
                }
            }
            "prowl_files" => {
                let args: FilesArgs = match parse_args(raw_args) {
                    Ok(a) => a,
                    Err(e) => return (e, true),
                };
                match self
                    .ws
                    .files(args.glob.as_deref().unwrap_or(""), args.limit.unwrap_or(0))
                {
                    Ok(files) => (files.join("\n"), false),
                    Err(e) => (e.to_string(), true),
                }
            }
            other => (format!("unknown tool: {}", other), true),
        }
    }
}

fn write_response<W: Write>(out: &mut W, resp: &RpcResponse) -> Result<()> {
    let encoded = marshal_compact(resp);
    out.write_all(encoded.as_bytes())?;
    out.write_all(b"\n")?;
    Ok(())
}

fn parse_error_response() -> RpcResponse {
    RpcResponse {
        jsonrpc: "2.0",
        id: Value::Null,
        result: None,
        error: Some(RpcError {
            code: -32700,
            message: "parse error".to_string(),
        }),
    }
}

fn error_response(id: Value, code: i64, message: &str) -> RpcResponse {
    RpcResponse {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(RpcError {
            code,
            message: message.to_string(),
        }),
    }
}

#[derive(Debug, Clone)]
struct RpcRequest {
    method: String,
    id: Option<Value>,
    params: Option<Value>,
}

fn string_field(
    map: &serde_json::Map<String, Value>,
    key: &str,
) -> std::result::Result<String, ()> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(()),
    }
}

/// Parse a request line. `Ok(None)` corresponds to JSON `null`, which Go's
/// decoder accepts as a zero request (and therefore a notification).
fn parse_request(line: &str) -> std::result::Result<Option<RpcRequest>, ()> {
    let value: Value = serde_json::from_str(line).map_err(|_| ())?;
    match value {
        Value::Null => Ok(None),
        Value::Object(map) => {
            let _jsonrpc = string_field(&map, "jsonrpc")?;
            let method = string_field(&map, "method")?;
            let id = map.get("id").cloned();
            let params = map.get("params").cloned();
            Ok(Some(RpcRequest { method, id, params }))
        }
        _ => Err(()),
    }
}

fn parse_tool_params(value: &Value) -> std::result::Result<(String, Option<Value>), ()> {
    match value {
        Value::Null => Ok((String::new(), None)),
        Value::Object(map) => {
            let name = match map.get("name") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(_) => return Err(()),
            };
            let args = map.get("arguments").cloned();
            Ok((name, args))
        }
        _ => Err(()),
    }
}

fn parse_args<T: DeserializeOwned + Default>(
    raw: Option<&Value>,
) -> std::result::Result<T, String> {
    match raw {
        None => Ok(T::default()),
        Some(Value::Null) => Ok(T::default()),
        Some(v) => serde_json::from_value::<T>(v.clone()).map_err(|e| e.to_string()),
    }
}

#[derive(Debug, Deserialize, Default)]
struct SearchArgs {
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    regex: Option<bool>,
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

#[derive(Debug, Deserialize, Default)]
struct ReadArgs {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    start_line: Option<i64>,
    #[serde(default)]
    end_line: Option<i64>,
}

#[derive(Debug, Deserialize, Default)]
struct FilesArgs {
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

/// An MCP tool definition.
#[derive(Debug, Clone, Serialize)]
pub struct McpTool {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

#[derive(Serialize)]
struct RpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<RpcResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<RpcError>,
}

#[derive(Serialize)]
struct RpcError {
    code: i64,
    message: String,
}

enum RpcResult {
    ToolsList(Vec<McpTool>),
    Other(Value),
}

impl Serialize for RpcResult {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            RpcResult::ToolsList(tools) => {
                let mut st = serializer.serialize_struct("ToolsListResult", 1)?;
                st.serialize_field("tools", tools)?;
                st.end()
            }
            RpcResult::Other(v) => v.serialize(serializer),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::open_workspace;
    use std::fs;
    use std::path::PathBuf;

    fn project(name: &str) -> (PathBuf, Workspace) {
        let root = std::env::temp_dir().join(format!(
            "toren-prowl-mcp-{}-{}-{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("app")).unwrap();
        fs::write(
            root.join("main.go"),
            "package main\n\nfunc HandleLogin() {}\nconst key = \"sk-proj-abcdefghijklmnopqrstuvwxyz0123\"\n",
        )
        .unwrap();
        fs::write(
            root.join("app/config.yaml"),
            "db:\n  password: \"hunter2hunter2\"\n  url: postgres://app:s3cretpass@db/app\n",
        )
        .unwrap();
        fs::write(root.join(".env"), "API_TOKEN=abcdefgh12345678\n").unwrap();
        fs::create_dir_all(root.join("node_modules/x")).unwrap();
        fs::write(root.join("node_modules/x/index.js"), "HandleLogin\n").unwrap();
        let ws = open_workspace(&root).unwrap();
        (root, ws)
    }

    fn serve(ws: &Workspace, input: &str) -> Vec<Value> {
        let mut out: Vec<u8> = Vec::new();
        MCPServer::new(ws)
            .serve(input.as_bytes(), &mut out)
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn round_trip_and_no_reply_to_notifications() {
        let _guard = crate::lock_env();
        let (root, ws) = project("roundtrip");
        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"prowl_search","arguments":{"query":"HandleLogin"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"prowl_read","arguments":{"path":"../../etc/passwd"}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"prowl_files","arguments":{"glob":"*.go"}}}"#,
        ]
        .join("\n")
            + "\n";
        let responses = serve(&ws, &input);
        assert_eq!(responses.len(), 5);
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[0]["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(responses[0]["result"]["serverInfo"]["name"], "toren-prowl");
        assert_eq!(responses[0]["result"]["serverInfo"]["version"], "0.2.0");
        assert_eq!(responses[0]["result"]["capabilities"]["tools"], json!({}));

        let tools = responses[1]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 3);
        assert_eq!(tools[0]["name"], "prowl_search");
        assert_eq!(tools[1]["name"], "prowl_read");
        assert_eq!(tools[2]["name"], "prowl_files");
        assert_eq!(tools[0]["inputSchema"]["required"], json!(["query"]));
        assert!(tools[0]["inputSchema"]["properties"]["query"].is_object());

        let text = responses[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(text.contains("main.go:3:"));
        assert!(!text.contains("node_modules"));
        assert_eq!(responses[2]["result"]["isError"], false);

        assert_eq!(responses[3]["result"]["isError"], true);
        assert_eq!(
            responses[3]["result"]["content"][0]["text"],
            "prowl: path is outside the workspace"
        );

        assert!(responses[4]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("main.go"));
        assert_eq!(responses[4]["result"]["isError"], false);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_errors_and_protocol_edge_cases() {
        let _guard = crate::lock_env();
        let (root, ws) = project("edges");
        let input = [
            "not json",
            r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":"s","method":"bogus"}"#,
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call"}"#,
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"nope"}}"#,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"prowl_read","arguments":{"path":"app/config.yaml","start_line":2,"end_line":2}}}"#,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"prowl_read","arguments":{"path":"main.go","start_line":"x"}}}"#,
        ]
        .join("\n")
            + "\n";
        let responses = serve(&ws, &input);
        // parse error + id null notification skip + no-id skip + 7..11 = 7 responses
        assert_eq!(responses.len(), 7);
        assert_eq!(responses[0]["id"], Value::Null);
        assert_eq!(responses[0]["error"]["code"], -32700);
        assert_eq!(responses[0]["error"]["message"], "parse error");
        assert_eq!(responses[0]["jsonrpc"], "2.0");

        assert_eq!(responses[1]["id"], 7);
        assert_eq!(responses[1]["result"], json!({}));

        assert_eq!(responses[2]["id"], "s");
        assert_eq!(responses[2]["error"]["code"], -32601);
        assert_eq!(responses[2]["error"]["message"], "method not found: bogus");

        assert_eq!(responses[3]["id"], 8);
        assert_eq!(responses[3]["error"]["code"], -32602);
        assert_eq!(responses[3]["error"]["message"], "invalid params");

        assert_eq!(responses[4]["id"], 9);
        assert_eq!(responses[4]["result"]["isError"], true);
        assert_eq!(
            responses[4]["result"]["content"][0]["text"],
            "unknown tool: nope"
        );

        assert_eq!(
            responses[5]["result"]["content"][0]["text"],
            "2:   password: \"[REDACTED:assignment]\"\n"
        );

        assert_eq!(responses[6]["result"]["isError"], true);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tool_call_arguments_defaults_and_errors() {
        let _guard = crate::lock_env();
        let (root, ws) = project("args");
        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"prowl_search"}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"prowl_search","arguments":null}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"prowl_search","arguments":{"query":"handlelogin"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"prowl_search","arguments":{"query":"API_TOKEN"}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"prowl_search","arguments":{"query":"HandleLogin","glob":"*.yaml"}}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"prowl_files"}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"prowl_files","arguments":{"limit":1}}}"#,
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"prowl_search","arguments":{"query":"x","limit":"bad"}}}"#,
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":null}"#,
        ]
        .join("\n")
            + "\n";
        let responses = serve(&ws, &input);
        assert_eq!(responses.len(), 9);

        // Missing/absent arguments default to empty query => no matches.
        assert_eq!(responses[0]["result"]["content"][0]["text"], "no matches");
        assert_eq!(responses[0]["result"]["isError"], false);
        assert_eq!(responses[1]["result"]["content"][0]["text"], "no matches");

        // smart-case lookup finds the HandleLogin line and does not search .env
        let text = responses[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(text.contains("main.go:3: func HandleLogin()"));
        assert!(!text.contains("abcdefghijklmnopqrstuvwxyz"));
        assert_eq!(responses[3]["result"]["content"][0]["text"], "no matches");

        // glob restricts to yaml
        assert_eq!(responses[4]["result"]["content"][0]["text"], "no matches");

        let files = responses[5]["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(files.contains("main.go"));
        assert!(!files.contains(".env"));
        assert!(!files.contains("node_modules"));

        let one = responses[6]["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert_eq!(one.lines().count(), 1);

        assert_eq!(responses[7]["result"]["isError"], true);
        // params:null unmarshals to empty name => unknown tool
        assert_eq!(
            responses[8]["result"]["content"][0]["text"],
            "unknown tool: "
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn response_shapes_and_escaping() {
        let _guard = crate::lock_env();
        let (root, ws) = project("shape");
        let input = r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#;
        let mut out: Vec<u8> = Vec::new();
        MCPServer::new(&ws)
            .serve(input.as_bytes(), &mut out)
            .unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.ends_with('\n'));
        assert!(s.starts_with(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":"#));
        // Go sorts map keys inside result: capabilities, protocolVersion, serverInfo
        assert!(s.find("\"capabilities\"").unwrap() < s.find("\"protocolVersion\"").unwrap());

        let input = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let mut out: Vec<u8> = Vec::new();
        MCPServer::new(&ws)
            .serve(input.as_bytes(), &mut out)
            .unwrap();
        let s = String::from_utf8(out).unwrap();
        // tool struct field order: name, description, inputSchema
        let n = s.find("\"name\":\"prowl_search\"").unwrap();
        let d = s.find("\"description\":").unwrap();
        let i = s.find("\"inputSchema\":").unwrap();
        assert!(n < d && d < i);

        let _ = fs::remove_dir_all(&root);
    }
}
