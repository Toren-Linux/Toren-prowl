//! Secret detection and masking.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::{Captures, Regex};

struct SecretPattern {
    vendor: &'static str,
    re: Regex,
    pem: bool,
}

fn secret_patterns() -> &'static [SecretPattern] {
    static PATTERNS: OnceLock<Vec<SecretPattern>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let pat = |vendor, pattern: &str, pem| SecretPattern {
            vendor,
            re: Regex::new(pattern).expect("valid secret pattern"),
            pem,
        };
        vec![
            pat(
                "private_key",
                r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
                true,
            ),
            pat(
                "anthropic",
                r"(?-u:\b)sk-ant-(?:api[0-9]{2}|admin[0-9]{2}|sid[0-9]{2})?-[A-Za-z0-9_-]{20,}",
                false,
            ),
            pat(
                "openrouter",
                r"(?-u:\b)sk-or-v1-[0-9a-fA-F]{40,}(?-u:\b)",
                false,
            ),
            pat(
                "openai",
                r"(?-u:\b)sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}(?-u:\b)|(?-u:\b)sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}(?-u:\b)",
                false,
            ),
            pat("google", r"(?-u:\b)AIza[0-9A-Za-z_-]{35}(?-u:\b)", false),
            pat(
                "github",
                r"(?-u:\b)(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}(?-u:\b)|(?-u:\b)github_pat_[A-Za-z0-9_]{22,}(?-u:\b)",
                false,
            ),
            pat(
                "aws",
                r"(?-u:\b)(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}(?-u:\b)",
                false,
            ),
            pat(
                "slack",
                r"(?-u:\b)xox[bpars]-[0-9]{8,}-[0-9A-Za-z-]{10,}(?-u:\b)",
                false,
            ),
            pat(
                "stripe",
                r"(?-u:\b)(?:sk|rk)_live_[0-9a-zA-Z]{24,}(?-u:\b)",
                false,
            ),
            pat(
                "huggingface",
                r"(?-u:\b)hf_[A-Za-z0-9]{24,}(?-u:\b)",
                false,
            ),
            pat("groq", r"(?-u:\b)gsk_[A-Za-z0-9]{32,}(?-u:\b)", false),
            pat(
                "perplexity",
                r"(?-u:\b)pplx-[A-Za-z0-9]{32,}(?-u:\b)",
                false,
            ),
            pat("xai", r"(?-u:\b)xai-[A-Za-z0-9]{32,}(?-u:\b)", false),
            pat("npm", r"(?-u:\b)npm_[A-Za-z0-9]{36}(?-u:\b)", false),
            pat(
                "pypi",
                r"(?-u:\b)pypi-AgEI[A-Za-z0-9_-]{30,}(?-u:\b)",
                false,
            ),
        ]
    })
}

/// MaskReport summarizes how many secrets were masked by vendor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaskReport {
    pub total: usize,
    pub vendors: BTreeMap<String, usize>,
}

/// MaskSecrets redacts unambiguous vendor secrets and API keys from s before
/// anything is returned to an agent.
pub fn mask_secrets(s: &str) -> (String, MaskReport) {
    let mut report = MaskReport {
        total: 0,
        vendors: BTreeMap::new(),
    };
    let mut out = s.to_string();
    for pat in secret_patterns() {
        let vendor = pat.vendor;
        let pem = pat.pem;
        let replaced = pat.re.replace_all(&out, |caps: &Captures<'_>| {
            let matched = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            report.total += 1;
            *report.vendors.entry(vendor.to_string()).or_insert(0) += 1;
            if pem {
                format!("[REDACTED:{}]", vendor)
            } else {
                mask_token(vendor, matched)
            }
        });
        out = replaced.into_owned();
    }
    // Values that are secret by where they sit rather than by their shape:
    // a password, token or key given a value, and the password in a URL.
    for gp in generic_patterns() {
        let vendor = gp.vendor;
        let group = gp.group;
        let replaced = gp.re.replace_all(&out, |caps: &Captures<'_>| {
            let whole = match caps.get(0) {
                Some(m) => m,
                None => return String::new(),
            };
            let value_match = match caps.get(group) {
                Some(m) => m,
                None => return whole.as_str().to_string(),
            };
            let value = value_match.as_str();
            if value.contains("REDACTED") || looks_like_code(value) {
                return whole.as_str().to_string();
            }
            let start = value_match.start() - whole.start();
            let end = value_match.end() - whole.start();
            report.total += 1;
            *report.vendors.entry(vendor.to_string()).or_insert(0) += 1;
            let m = whole.as_str();
            format!("{}[REDACTED:{}]{}", &m[..start], vendor, &m[end..])
        });
        out = replaced.into_owned();
    }
    (out, report)
}

struct GenericPattern {
    vendor: &'static str,
    re: Regex,
    group: usize,
}

const SECRET_NAME: &str = r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token)";

const SECRET_NAME_UPPER: &str = r"(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API[_-]?KEY|APIKEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CLIENT[_-]?SECRET|AUTH[_-]?TOKEN)";

fn generic_patterns() -> &'static [GenericPattern] {
    static PATTERNS: OnceLock<Vec<GenericPattern>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            // key = "value" / key: 'value' / "key": "value" in code, YAML, JSON, TOML
            GenericPattern {
                vendor: "assignment",
                group: 1,
                re: Regex::new(&format!(
                    r#"(?i)[0-9A-Za-z_.-]*{}["']?[ \t\n\f\r]*[:=][ \t\n\f\r]*["']([^"' \t\n\f\r]{{8,}})["']"#,
                    SECRET_NAME
                ))
                .expect("valid assignment pattern"),
            },
            // KEY=value lines of .env files and shell scripts
            GenericPattern {
                vendor: "assignment",
                group: 1,
                re: Regex::new(&format!(
                    r#"(?im)^[ \t]*(?:export[ \t]+)?[A-Z0-9_]*{}[ \t]*=[ \t]*([^ \t\n\f\r"'#$]{{8,}})"#,
                    SECRET_NAME_UPPER
                ))
                .expect("valid env assignment pattern"),
            },
            // scheme://user:password@host
            GenericPattern {
                vendor: "url_password",
                group: 1,
                re: Regex::new(
                    r"(?-u:\b)[a-zA-Z][a-zA-Z0-9+.-]*://[^ \t\n\f\r:/@]+:([^ \t\n\f\r@/]{3,})@",
                )
                .expect("valid url pattern"),
            },
        ]
    })
}

/// looksLikeCode keeps a value that is a reference rather than a secret: a
/// call, a variable, a template placeholder.
pub fn looks_like_code(v: &str) -> bool {
    v.chars()
        .any(|c| matches!(c, '(' | ')' | '{' | '}' | '<' | '>' | '$'))
        || v.starts_with("os.")
        || v.starts_with("process.env")
}

/// mask_token keeps a short non-sensitive prefix and the last 4 characters so
/// code citations remain debuggable.
pub fn mask_token(vendor: &str, tok: &str) -> String {
    if tok.len() <= 10 {
        return format!("[REDACTED:{}]", vendor);
    }
    let mut prefix_len: usize = 6;
    let mut set = false;
    if let Some(idx) = tok.find('_') {
        if idx > 0 && idx < 11 {
            prefix_len = idx + 1;
            set = true;
        }
    }
    if !set {
        if tok.starts_with("sk-ant-") {
            prefix_len = 7;
        } else if tok.starts_with("sk-or-v1-") {
            prefix_len = 9;
        } else if tok.starts_with("sk-proj-") {
            prefix_len = 8;
        }
    }
    if prefix_len >= tok.len() - 4 {
        return format!("[REDACTED:{}]", vendor);
    }
    let suffix = &tok[tok.len() - 4..];
    format!("{}***REDACTED:{}***{}", &tok[..prefix_len], vendor, suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_all_vendor_patterns() {
        // Tokens are assembled at runtime so no literal secret-like value sits
        // in the test source.
        let private_key = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----",
            ["MIIEowIBAAKCAQEAtest", "morekey"].join("")
        );
        let anthropic = format!("sk-ant-api03-{}", "1234567890abcdefghijklmnopqrstuvwxyz");
        let anthropic_base = format!("sk-ant-sid01-{}", "1234567890abcdefghijklmnopqrstuvwxyz");
        let anthropic_admin = format!("sk-ant-admin01-{}", "1234567890abcdefghijklmnopqrstuvwxyz");
        let openrouter = format!("sk-or-v1-{}", "0123456789abcdef".repeat(4));
        let openai = format!("sk-proj-{}", "1234567890abcdefghijklmnopqrstuvwxyz");
        let openai_legacy = format!("sk-{}T3BlbkFJ{}", "a".repeat(20), "b".repeat(20));
        let google = format!("AIza{}", "SyDummyKey1234567890123456789012345");
        let github = format!("ghp_{}", "1234567890abcdefghijklmnopqrstuvwxyz12");
        let github_pat = format!("github_pat_{}", "a".repeat(30));
        let aws = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let slack = format!("xoxb-{}-{}", "12345678", "abcdefghijklmnopqrst");
        let stripe = format!("sk_live_{}", "a".repeat(30));
        let huggingface = format!("hf_{}", "a".repeat(30));
        let groq = format!("gsk_{}", "a".repeat(40));
        let perplexity = format!("pplx-{}", "a".repeat(40));
        let xai = format!("xai-{}", "a".repeat(40));
        let npm = format!("npm_{}", "a".repeat(36));
        let pypi = format!("pypi-AgEI{}", "a".repeat(40));

        let cases: Vec<(&str, String, String)> = vec![
            (
                "private_key",
                private_key,
                "MIIEowIBAAKCAQEAtest".to_string(),
            ),
            (
                "anthropic",
                anthropic,
                "1234567890abcdefghijklmnopqrstuvwxyz".to_string(),
            ),
            (
                "anthropic",
                anthropic_base,
                "1234567890abcdefghijklmnopqrstuvwxyz".to_string(),
            ),
            (
                "anthropic",
                anthropic_admin,
                "1234567890abcdefghijklmnopqrstuvwxyz".to_string(),
            ),
            ("openrouter", openrouter, "0123456789abcdef".to_string()),
            (
                "openai",
                openai,
                "1234567890abcdefghijklmnopqrstuvwxyz".to_string(),
            ),
            ("openai", openai_legacy, "aaaaaaaaaaaaaaaaaaaa".to_string()),
            (
                "google",
                google.clone(),
                "1234567890123456789012345".to_string(),
            ),
            (
                "github",
                github.clone(),
                "1234567890abcdefghijklmnopqrstuvwxyz".to_string(),
            ),
            ("github", github_pat, "a".repeat(30)),
            ("aws", aws.clone(), "IOSFODNN7EXAMPLE".to_string()),
            ("slack", slack, "abcdefghijklmnopqrst".to_string()),
            ("stripe", stripe, "a".repeat(30)),
            ("huggingface", huggingface, "a".repeat(30)),
            ("groq", groq, "a".repeat(40)),
            ("perplexity", perplexity, "a".repeat(40)),
            ("xai", xai, "a".repeat(40)),
            ("npm", npm, "a".repeat(36)),
            ("pypi", pypi, "a".repeat(40)),
        ];

        for (vendor, token, forbidden) in cases {
            let (masked, report) = mask_secrets(&token);
            assert_eq!(report.total, 1, "vendor {vendor}: {masked}");
            assert_eq!(report.vendors.get(vendor), Some(&1), "vendor {vendor}");
            assert!(
                !masked.contains(&forbidden),
                "vendor {vendor} leaked: {masked}"
            );
            assert!(masked.contains("REDACTED"), "vendor {vendor}: {masked}");
        }
    }

    #[test]
    fn masks_token_prefixes_and_short_values() {
        assert_eq!(
            mask_token("github", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
            "ghp_***REDACTED:github***6789"
        );
        assert_eq!(
            mask_token("openai", "sk-proj-abcdefghijklmnopqrstuvwxyz"),
            "sk-proj-***REDACTED:openai***wxyz"
        );
        assert_eq!(
            mask_token("openrouter", "sk-or-v1-0123456789abcdef"),
            "sk-or-v1-***REDACTED:openrouter***cdef"
        );
        assert_eq!(
            mask_token("anthropic", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz"),
            "sk-ant-***REDACTED:anthropic***wxyz"
        );
        assert_eq!(
            mask_token("google", "AIzaSyDummyKey1234567890123456789012345"),
            "AIzaSy***REDACTED:google***2345"
        );
        assert_eq!(mask_token("small", "short"), "[REDACTED:small]");
        assert_eq!(
            mask_token("edge", "abcdefghijklm"),
            "abcdef***REDACTED:edge***jklm"
        );
        // prefix_len >= len - 4 collapses to a plain marker
        assert_eq!(mask_token("edge", "sk-ant-1234"), "[REDACTED:edge]");
    }

    #[test]
    fn generic_masking_leaves_code_alone() {
        for (input, want) in [
            (
                r#"password: "hunter2hunter2""#,
                r#"password: "[REDACTED:assignment]""#,
            ),
            (
                r#""apiKey": "abcd1234efgh5678""#,
                r#""apiKey": "[REDACTED:assignment]""#,
            ),
            (
                "export DB_PASSWORD=supersecret99",
                "export DB_PASSWORD=[REDACTED:assignment]",
            ),
            (
                "GITHUB_TOKEN_PATH=/run/secrets/gh",
                "GITHUB_TOKEN_PATH=/run/secrets/gh",
            ),
            (
                "https://user:pa55word@example.com/x",
                "https://user:[REDACTED:url_password]@example.com/x",
            ),
            ("token := getToken()", "token := getToken()"),
            (
                r#"password = os.Getenv("PASSWORD")"#,
                r#"password = os.Getenv("PASSWORD")"#,
            ),
            (
                r#"secret: "${{ secrets.DEPLOY_KEY }}""#,
                r#"secret: "${{ secrets.DEPLOY_KEY }}""#,
            ),
            (
                r#"const tokenizer = "wordpiece-tokens""#,
                r#"const tokenizer = "wordpiece-tokens""#,
            ),
            (r#"password: "getToken()""#, r#"password: "getToken()""#),
            (
                r#"password: "process.env.PASSWORD""#,
                r#"password: "process.env.PASSWORD""#,
            ),
        ] {
            let (got, _) = mask_secrets(input);
            assert_eq!(got, want, "input: {input}");
        }
    }

    #[test]
    fn generic_assignment_patterns() {
        let (got, report) = mask_secrets(r#"password = 'singlequote1'"#);
        assert_eq!(got, r#"password = '[REDACTED:assignment]'"#);
        assert_eq!(report.total, 1);
        assert_eq!(report.vendors.get("assignment"), Some(&1));

        let (got, report) = mask_secrets("line one\nDB_PASSWORD=hunter2hunter2\nline three");
        assert_eq!(
            got,
            "line one\nDB_PASSWORD=[REDACTED:assignment]\nline three"
        );
        assert_eq!(report.total, 1);
        assert_eq!(report.total, 1);

        let (got, report) = mask_secrets("first=1\r\nexport API_KEY=hunter2hunter2\r\n");
        assert_eq!(got, "first=1\r\nexport API_KEY=[REDACTED:assignment]\r\n");
        assert_eq!(report.total, 1);

        let (got, report) = mask_secrets("a\nPASSWORD=12345678\nb\nTOKEN=abcdefgh\nc");
        assert_eq!(
            got,
            "a\nPASSWORD=[REDACTED:assignment]\nb\nTOKEN=[REDACTED:assignment]\nc"
        );
        assert_eq!(report.total, 2);
        assert_eq!(report.vendors.get("assignment"), Some(&2));

        let (got, report) =
            mask_secrets("https://user:pa55word@example.com/x and http://u:secretpass@host/y");
        assert_eq!(got, "https://user:[REDACTED:url_password]@example.com/x and http://u:[REDACTED:url_password]@host/y");
        assert_eq!(report.total, 2);
        assert_eq!(report.vendors.get("url_password"), Some(&2));
    }

    #[test]
    fn empty_report_has_no_vendors() {
        let (got, report) = mask_secrets("nothing secret here");
        assert_eq!(got, "nothing secret here");
        assert_eq!(report.total, 0);
        assert!(report.vendors.is_empty());
    }
}
