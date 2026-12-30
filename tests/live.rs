//! Asks the coding tools themselves whether they see prowl after `wire`, so a
//! tool that moves its settings file is noticed. Tools that are not installed
//! are skipped. Run: cargo test --test live -- --ignored --nocapture

use std::path::Path;
use std::process::{Command, Stdio};
use std::{env, fs, net::TcpListener, thread, time::Duration};

const TOOLS: [(&str, &str); 3] = [
    ("claude", "claude"),
    ("opencode", "opencode"),
    ("antigravity", "agy"),
];

/// Runs a command that knows only the throwaway home; returns all it printed.
fn run(home: &Path, args: &[&str]) -> String {
    let bin = Path::new(env!("CARGO_BIN_EXE_toren-prowl"));
    let path = format!(
        "{}:{}",
        bin.parent().unwrap().display(),
        env::var("PATH").unwrap()
    );
    let out = Command::new("timeout")
        .arg("60")
        .args(args)
        .current_dir(home)
        .env_clear()
        .env("HOME", home)
        .env("PATH", path)
        .env("TERM", "dumb")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

/// A line that starts with the server's name, whatever mark comes before it.
fn lists_prowl(out: &str) -> bool {
    out.lines().any(|l| {
        l.trim_start_matches(|c: char| !c.is_alphanumeric())
            .starts_with("prowl")
    })
}

fn sees_prowl(home: &Path, bin: &str) -> bool {
    // OpenCode lists nothing until its server has started, so ask again.
    for _ in 0..5 {
        let out = run(home, &[bin, "mcp", "list"]);
        if lists_prowl(&out) {
            return true;
        }
        println!("{bin} mcp list: {}", out.trim());
        thread::sleep(Duration::from_secs(1));
    }
    false
}

#[test]
#[ignore = "runs the installed coding tools"]
fn installed_tools_see_prowl() {
    let home = env::temp_dir().join(format!("wire-live-{}", std::process::id()));
    fs::create_dir_all(&home).unwrap();
    let mut failed = Vec::new();
    for (id, bin) in TOOLS {
        if !env::split_paths(&env::var_os("PATH").unwrap()).any(|d| d.join(bin).is_file()) {
            println!("SKIPPED {id}: {bin} is not installed");
            continue;
        }
        if id == "opencode" {
            // Its own port, so it does not meet the user's running server.
            let free = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = free.local_addr().unwrap().port().to_string();
            drop(free);
            run(&home, &[bin, "service", "set", "port", &port]);
        }
        run(&home, &["toren-prowl", "wire", id]);
        if sees_prowl(&home, bin) {
            println!("ok {id}");
        } else {
            failed.push(id);
        }
        if id == "opencode" {
            run(&home, &[bin, "service", "stop"]);
        }
    }
    let _ = fs::remove_dir_all(&home);
    assert!(failed.is_empty(), "wired, but not seen by: {failed:?}");
}
