//! Workspace confinement and line reading.

use std::fs;
use std::path::{Path, PathBuf};

use crate::secrets::mask_secrets;
use crate::{ProwlError, Result};

/// MaxFileBytes is the largest file prowl reads or searches; bigger files are
/// generated output or data, not code worth handing to an agent.
pub const MAX_FILE_BYTES: u64 = 1 << 20;

/// MaxReadLines caps one read, so a single call cannot pull a whole large file.
pub const MAX_READ_LINES: i64 = 400;

/// Directories never searched, listed or read.
pub(crate) const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".next",
    "dist",
    "build",
    "target",
    ".cache",
    "__pycache__",
    ".venv",
    "venv",
];

pub(crate) fn is_skip_dir(name: &str) -> bool {
    SKIP_DIRS.contains(&name)
}

/// Workspace is the one directory prowl may read. Every path an agent names is
/// resolved, symlinks included, and refused when it lands outside it, so a link
/// inside the project cannot hand out ~/.ssh or /etc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    /// Absolute, symlink-resolved root directory.
    pub root: String,
}

/// OpenWorkspace resolves root to an absolute, symlink-free directory.
pub fn open_workspace<P: AsRef<Path>>(root: P) -> Result<Workspace> {
    let orig_path = root.as_ref();
    let empty = orig_path.as_os_str().is_empty();
    let orig_display = if empty {
        ".".to_string()
    } else {
        orig_path.to_string_lossy().into_owned()
    };
    let effective: PathBuf = if empty {
        PathBuf::from(".")
    } else {
        orig_path.to_path_buf()
    };
    let abs = if effective.is_absolute() {
        effective
    } else {
        std::env::current_dir()?.join(effective)
    };
    let real = fs::canonicalize(&abs)?;
    let meta = fs::metadata(&real)?;
    if !meta.is_dir() {
        return Err(ProwlError::new(format!(
            "prowl: {} is not a directory",
            orig_display
        )));
    }
    Ok(Workspace {
        root: real.to_string_lossy().into_owned(),
    })
}

impl Workspace {
    pub fn open<P: AsRef<Path>>(root: P) -> Result<Workspace> {
        open_workspace(root)
    }

    /// Resolve turns a workspace-relative path into an absolute one inside the
    /// root, following symlinks, and refuses anything outside it or in a
    /// skipped folder.
    pub fn resolve(&self, rel: &str) -> Result<String> {
        if rel.is_empty() || Path::new(rel).is_absolute() {
            return Err(err_outside());
        }
        let full = Path::new(&self.root).join(rel);
        let real = fs::canonicalize(&full)?;
        if !self.inside(&real) {
            return Err(err_outside());
        }
        let inner = real
            .strip_prefix(Path::new(&self.root))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        for part in inner.split('/') {
            if !part.is_empty() && is_skip_dir(part) {
                return Err(ProwlError::new(format!(
                    "prowl: {} is in a folder prowl does not read",
                    rel
                )));
            }
        }
        Ok(real.to_string_lossy().into_owned())
    }

    fn inside(&self, path: &Path) -> bool {
        path.starts_with(Path::new(&self.root))
    }

    /// Rel is path relative to the root, with forward slashes.
    pub fn rel(&self, path: &str) -> String {
        match Path::new(path).strip_prefix(Path::new(&self.root)) {
            Ok(inner) => inner.to_string_lossy().into_owned(),
            Err(_) => path.to_string(),
        }
    }

    /// ReadRange returns lines start..end (1-based, end 0 for the end, at most
    /// MaxReadLines) of a workspace file, numbered, with secrets masked.
    pub fn read_range(&self, rel: &str, start: i64, end: i64) -> Result<String> {
        let full = self.resolve(rel)?;
        let meta = fs::metadata(&full)?;
        if meta.is_dir() {
            return Err(ProwlError::new(format!("prowl: {} is a directory", rel)));
        }
        if meta.len() > MAX_FILE_BYTES {
            return Err(ProwlError::new(format!(
                "prowl: {} is larger than {} bytes",
                rel, MAX_FILE_BYTES
            )));
        }
        let raw = fs::read(&full)?;
        if is_binary(&raw) {
            return Err(ProwlError::new(format!(
                "prowl: {} is not a text file",
                rel
            )));
        }
        let text = String::from_utf8(raw).expect("binary check guarantees UTF-8");
        let (masked, _) = mask_secrets(&text);
        let lines: Vec<&str> = masked.split('\n').collect();
        let line_count = lines.len() as i64;
        let mut start = start;
        let mut end = end;
        if start < 1 {
            start = 1;
        }
        if end <= 0 || end > line_count {
            end = line_count;
        }
        if start > end {
            return Err(ProwlError::new(format!(
                "prowl: invalid line range {}-{} (file has {} lines)",
                start, end, line_count
            )));
        }
        if end - start + 1 > MAX_READ_LINES {
            end = start + MAX_READ_LINES - 1;
        }
        let mut out = String::new();
        let mut i = start;
        while i <= end {
            out.push_str(&format!("{}: {}\n", i, lines[(i - 1) as usize]));
            i += 1;
        }
        Ok(out)
    }
}

fn err_outside() -> ProwlError {
    ProwlError::new("prowl: path is outside the workspace")
}

/// A file is binary when it contains a NUL byte or is not valid UTF-8.
pub(crate) fn is_binary(b: &[u8]) -> bool {
    if b.contains(&0) {
        return true;
    }
    std::str::from_utf8(b).is_err()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "toren-prowl-ws-{}-{}-{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        let mut f = fs::File::create(p).unwrap();
        f.write_all(body.as_bytes()).unwrap();
    }

    #[test]
    fn read_range_masks_caps_and_clamps() {
        let root = temp_dir("read");
        write(
            &root,
            "app/config.yaml",
            "db:\n  password: \"hunter2hunter2\"\n  url: postgres://app:s3cretpass@db/app\n",
        );
        let ws = open_workspace(&root).unwrap();

        let got = ws.read_range("app/config.yaml", 0, 0).unwrap();
        assert!(!got.contains("hunter2hunter2"));
        assert!(!got.contains("s3cretpass"));
        assert!(got.contains("2:   password: \"[REDACTED:assignment]\""));
        assert!(got.contains("postgres://app:[REDACTED:url_password]@db/app"));

        let got = ws.read_range("app/config.yaml", 2, 2).unwrap();
        assert_eq!(got, "2:   password: \"[REDACTED:assignment]\"\n");

        // negative start clamps to 1
        let got = ws.read_range("app/config.yaml", -5, 1).unwrap();
        assert!(got.starts_with("1: db:\n"));

        let big = "x\n".repeat(1000);
        write(&root, "big.txt", &big);
        let got = ws.read_range("big.txt", 1, 0).unwrap();
        assert_eq!(got.matches('\n').count(), MAX_READ_LINES as usize);

        // range past EOF is an error
        let err = ws.read_range("big.txt", 5000, 0).unwrap_err().to_string();
        assert!(err.starts_with("prowl: invalid line range 5000-1001"));

        // explicit invalid range
        let err = ws.read_range("big.txt", 10, 5).unwrap_err().to_string();
        assert_eq!(err, "prowl: invalid line range 10-5 (file has 1001 lines)");

        let err = ws.read_range("app/config.yaml", 1, 0);
        assert!(err.is_ok());
        let err = ws.read_range("app", 1, 0).unwrap_err().to_string();
        assert_eq!(err, "prowl: app is a directory");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_range_binary_and_large_files() {
        let root = temp_dir("binary");
        write(&root, "nul.bin", "abc\0def");
        fs::write(root.join("bad.bin"), [0xff, 0xfe, 0x61]).unwrap();
        let big = "a".repeat((MAX_FILE_BYTES + 1) as usize);
        write(&root, "big.txt", &big);
        let ws = open_workspace(&root).unwrap();

        assert_eq!(
            ws.read_range("nul.bin", 1, 0).unwrap_err().to_string(),
            "prowl: nul.bin is not a text file"
        );
        assert_eq!(
            ws.read_range("bad.bin", 1, 0).unwrap_err().to_string(),
            "prowl: bad.bin is not a text file"
        );
        assert_eq!(
            ws.read_range("big.txt", 1, 0).unwrap_err().to_string(),
            format!("prowl: big.txt is larger than {} bytes", MAX_FILE_BYTES)
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_outside_and_skipped_folders() {
        let root = temp_dir("security");
        let outside = temp_dir("outside");
        fs::write(outside.join("id_rsa"), "private").unwrap();
        write(&root, "node_modules/x/index.js", "x\n");
        write(&root, "ok.txt", "ok\n");
        std::os::unix::fs::symlink(outside.join("id_rsa"), root.join("link")).unwrap();
        let ws = open_workspace(&root).unwrap();

        let outside_name = outside.file_name().unwrap().to_string_lossy().into_owned();
        for p in [
            "link".to_string(),
            format!("../{}/id_rsa", outside_name),
            "/etc/passwd".to_string(),
            "node_modules/x/index.js".to_string(),
            String::new(),
        ] {
            assert!(
                ws.read_range(&p, 1, 0).is_err(),
                "read {p:?} should be refused"
            );
        }
        let err = ws
            .read_range("node_modules/x/index.js", 1, 0)
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "prowl: node_modules/x/index.js is in a folder prowl does not read"
        );
        let err = ws.read_range("link", 1, 0).unwrap_err().to_string();
        assert_eq!(err, "prowl: path is outside the workspace");
        let err = ws.read_range("", 1, 0).unwrap_err().to_string();
        assert_eq!(err, "prowl: path is outside the workspace");

        // root must be a directory
        fs::write(root.join("file.txt"), "x").unwrap();
        assert_eq!(
            open_workspace(root.join("file.txt"))
                .unwrap_err()
                .to_string(),
            format!(
                "prowl: {} is not a directory",
                root.join("file.txt").display()
            )
        );

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
}
