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
                // up to its END line, or the key lines that follow when that is missing;
                // code that only names the two markers is not a key
                r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----(?:(?:[^(){};<>]|\((?:GNU|MingW)[^)]*\))*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----|(?:(?:\s|\\[nr])+[A-Za-z0-9+/=]{16,})+)",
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
            pat(
                "jwt",
                r"(?-u:\b)eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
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
                // Keep the line breaks, so the lines after a key keep their numbers.
                let breaks = matched.matches('\n').count();
                format!("[REDACTED:{}]{}", vendor, "\n".repeat(breaks))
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
        let replaced = gp.re.replace_all(&out, |caps: &Captures<'_>| {
            let whole = match caps.get(0) {
                Some(m) => m,
                None => return String::new(),
            };
            // A pattern may offer the value in more than one spelling.
            let value_match = match caps.iter().skip(1).flatten().next() {
                Some(m) => m,
                None => return whole.as_str().to_string(),
            };
            let value = value_match.as_str();
            if value.contains("REDACTED") || looks_like_code(value, gp.place) {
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
    /// Its groups are the spellings of the value; the one that matched is masked.
    re: Regex,
    place: Place,
}

/// Where a value stands, which decides how readily it is taken for code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// In quotes.
    Quoted,
    /// `KEY=value` with no spaces: settings, not code.
    Env,
    /// Without quotes after `=` or `:`, where types and variables show up too.
    Bare,
    /// Where code is the usual thing (`self.token = value`, `f(token=value)`): a plain
    /// name with no digit in it counts as code too.
    Loose,
}

/// How the name of a secret ends, in any case. `pass` needs something before it, or
/// "bypass" and "compass" would count.
const SECRET_NAME: &str = r"(?:password|passwd|passphrase|[_.-]pass|pwd|secret|token|apikey|(?:api|access|private|secret|encryption|signing|master)[_-]?key)(?:_base|_?[0-9]{1,2})?";

fn generic_patterns() -> &'static [GenericPattern] {
    static PATTERNS: OnceLock<Vec<GenericPattern>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let pat = |vendor, place, pattern: &str| GenericPattern {
            vendor,
            place,
            re: Regex::new(
                &pattern
                    .replace("NAME_UPPER", &SECRET_NAME.to_uppercase())
                    .replace("NAME", SECRET_NAME),
            )
            .expect("valid generic pattern"),
        };
        vec![
            // key = "value" / key: 'value' / "key": "value" in code, YAML, JSON, TOML,
            // with a type (key: &str = "value") or a subscript (env["key"] = "value")
            pat(
                "assignment",
                Place::Quoted,
                r#"(?i)[0-9A-Z_.-]*NAME\\?["']?\]?(?:[ \t]*:[ \t]*[&A-Z][\w.<>\[\]|&' ]{0,40})?[ \t\n\f\r]*(?::=|=>|[:=])[ \t\n\f\r]*[brfu]?\\?(?:"([^" \t\n\f\r]{8,}?)\\?"|'([^' \t\n\f\r]{8,}?)\\?')"#,
            ),
            // define('KEY', 'value') in PHP, where the value may hold spaces
            pat(
                "assignment",
                Place::Quoted,
                r#"(?i)define\([ \t]*["'][A-Z0-9_]*(?:NAME|_key|_salt)["'][ \t]*,[ \t]*(?:'([^'\n]{8,})'|"([^"\n]{8,})")"#,
            ),
            // <password>value</password>
            pat(
                "assignment",
                Place::Quoted,
                r"(?i)<[\w.:-]*NAME>[ \t]*([^< \t\n\f\r]{8,})[ \t]*</",
            ),
            // KEY=value lines of .env files and shell scripts
            pat(
                "assignment",
                Place::Env,
                r#"(?im)^[ \t]*(?:export[ \t]+)?(?:[A-Z0-9_]*NAME|pass)=([^ \t\n\f\r"']{8,})"#,
            ),
            // KEY=value elsewhere on a line: a compose list, docker -e, a Dockerfile
            pat(
                "assignment",
                Place::Env,
                r#"(?:^|[ \t\n"'?&;:,])[A-Z0-9_]*NAME_UPPER=([^ \t\n\f\r"'`;&,)]{8,})"#,
            ),
            // ENV KEY value in a Dockerfile, set -x KEY value in fish
            pat(
                "assignment",
                Place::Env,
                r#"(?im)^[ \t]*(?:ENV|set(?:[ \t]+-[a-z]+)+)[ \t]+[A-Z0-9_]*NAME[ \t]+["']?([^ \t\n\f\r"'=]{8,})"#,
            ),
            // key = value
            pat(
                "assignment",
                Place::Bare,
                r#"(?im)^[ \t]*(?:export[ \t]+)?[A-Z0-9_]*NAME[ \t]*=[ \t]*([^ \t\n\f\r"']{8,})"#,
            ),
            // spring.datasource.password = value
            pat(
                "assignment",
                Place::Loose,
                r#"(?im)^[ \t]*[A-Z0-9_.-]*NAME[ \t]*=[ \t]*([^ \t\n\f\r"']{8,})"#,
            ),
            // --password=value, ?token=value, ;Password=value;
            pat(
                "assignment",
                Place::Loose,
                r#"(?i)[ \t"'?&;:][A-Z0-9_.-]*NAME=([^ \t\n\f\r"'`;&,)]{8,})"#,
            ),
            // key: value lines of YAML, where the value is the rest of the line
            pat(
                "assignment",
                Place::Bare,
                r#"(?im)^[ \t]*(?:-[ \t]+)?["']?[0-9A-Z_.-]*NAME["']?[ \t]*:[ \t]+([^ \t\n\f\r"']{8,})[ \t]*(?:#[^\n]*)?\r?$"#,
            ),
            // ${KEY:-value}
            pat(
                "assignment",
                Place::Env,
                r#"(?i)\$\{[A-Z0-9_]*NAME:?[-=]([^ \t\n\f\r"'}]{8,})\}"#,
            ),
            // Authorization: Bearer value
            pat(
                "authorization",
                Place::Loose,
                r"(?i)(?-u:\b)bearer[ \t]+([A-Z0-9._~+/=-]{16,})",
            ),
            pat(
                "authorization",
                Place::Quoted,
                r#"(?i)authorization\\?["']?[ \t]*[:=,][ \t]*\\?["']?basic[ \t]+([A-Z0-9+/=]{8,})"#,
            ),
            // scheme://user:password@host, where the password may hold an @ itself
            pat(
                "url_password",
                Place::Quoted,
                r"(?-u:\b)[a-zA-Z][a-zA-Z0-9+.-]*://[^ \t\n\f\r:/@]*:([^ \t\n\f\r/]{3,})@",
            ),
        ]
    })
}

/// Keeps a value that is a reference rather than a secret: a call, a variable, a
/// template placeholder. It has to be one as a whole, since a password may hold any of
/// their characters.
fn looks_like_code(v: &str, place: Place) -> bool {
    static SHAPES: OnceLock<[Regex; 6]> = OnceLock::new();
    let [reference, placeholder, call, kind, name, argument] = SHAPES.get_or_init(|| {
        [
            // $NAME, os.environ, process.env.NAME, API_KEY (the name of a variable), and
            // a command or template left open
            r"^\$[A-Za-z_]+[0-9]?$|^os\.environ|^process\.env|^\$[({]|^\{\{|^`|^[A-Z][A-Z0-9_]*_(?:PASSWORD|PASSWD|PASS|PWD|SECRET|TOKEN|KEY)$",
            r"\$\{[^}]*\}|\$\([^)]*\)|\{\{[^}]*\}\}|\{[A-Za-z_][\w.]*\}|^<[^<>]*>$",
            r"^[A-Za-z_][\w.:]*[!?]?\(",
            // String, Option<String>, list[str], and what a line of code ends with
            r"^[A-Z][a-z]+(?:[A-Z][a-z]+)*$|^[A-Za-z_][\w.:]*(?:<.*>|\[.*\])$|[,;{(\[]$|^(?:self|this)\.|^::|^\(.*\)$",
            r"^[A-Za-z_.:/~(-]+$",
            // an argument on a line of its own: password=settings.password,
            r"^[A-Za-z_]+(?:\.[A-Za-z_]+)*[,)\[]+$|^[a-z_]+(?:\.[a-z_]+)+$",
        ]
        .map(|p| Regex::new(p).expect("valid code shape"))
    });
    // In quotes a call is whole; without them it may go on after a space.
    let is_call = call.is_match(v) && (place != Place::Quoted || v.ends_with(')'));
    let is_kind = matches!(place, Place::Bare | Place::Loose) && kind.is_match(v);
    let is_name = place == Place::Loose && name.is_match(v);
    let is_argument = place == Place::Env && argument.is_match(v);
    if reference.is_match(v) || is_call || is_kind || is_name || is_argument {
        return true;
    }
    // "${USER}-${TOKEN}": code, unless a secret's worth of text is left without them
    let rest = placeholder.replace_all(v, "");
    rest.len() < v.len() && rest.len() < 8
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
    fn named_secrets_are_masked_however_they_are_written() {
        for (input, secret) in [
            ("POSTGRES_PASSWORD: supersecret123", "supersecret123"),
            (
                "  - db_password: supersecret123  # the old one",
                "supersecret123",
            ),
            ("env:\r\n  POSTGRES_PASSWORD: changeme\r\n", "changeme"),
            ("SECRET_KEY=abcdefgh12345", "abcdefgh12345"),
            ("SECRET_KEY = \"django-insecure-12\"", "django-insecure-12"),
            ("token := \"abcdefgh12345\"", "abcdefgh12345"),
            ("DB_PASS=abcdefgh12345", "abcdefgh12345"),
            ("ENCRYPTION_KEY=abcdefgh12345", "abcdefgh12345"),
            ("DB_PASSWORD=hun#ter2hunter2", "ter2hunter2"),
            ("DB_PASSWORD=hun$ter2hunter2", "ter2hunter2"),
            ("password = \"hun<ter2hunter2\"", "ter2hunter2"),
            ("password = \"p{ssw}rd12345\"", "rd12345"),
            ("password = \"it's-hunter2\"", "hunter2"),
            ("password = \"ab(hunter2hunter2\"", "hunter2"),
            ("PASSWORD=Hunterhunter", "Hunterhunter"),
            ("PASSWORD=hunter2hunter2;", "hunter2"),
            ("SECRET_KEY_BASE=hunter2hunter2", "hunter2"),
            ("DB_PASSWORD_1=hunter2hunter2", "hunter2"),
            ("PASS=hunter2hunter2", "hunter2"),
            ("    - POSTGRES_PASSWORD=supersecret", "supersecret"),
            ("    - \"POSTGRES_PASSWORD=supersecret\"", "supersecret"),
            ("docker run -e DB_PASSWORD=supersecret pg", "supersecret"),
            ("ENV DB_PASSWORD=supersecret", "supersecret"),
            ("ENV DB_PASSWORD supersecret", "supersecret"),
            ("set -gx DB_PASSWORD supersecret", "supersecret"),
            ("mysql --password=hunter2hunter2 -u x", "hunter2"),
            ("Server=x;Password=hunter2hunter2;User=y", "hunter2"),
            ("https://example.com/?token=hunter2hunter2&x=1", "hunter2"),
            ("//npm.example.com/:_authToken=hunter2hunter2", "hunter2"),
            ("spring.datasource.password=hunter2hunter2", "hunter2"),
            ("db-password = hunter2hunter2", "hunter2"),
            ("x: ${DB_PASSWORD:-hunter2hunter2}", "hunter2"),
            ("let password: &str = \"hunter2hunter2\";", "hunter2"),
            ("const password: string = 'hunter2hunter2';", "hunter2"),
            ("password = b\"hunter2hunter2\"", "hunter2"),
            (
                "os.environ[\"DB_PASSWORD\"] = \"hunter2hunter2\"",
                "hunter2",
            ),
            ("{\\\"password\\\":\\\"hunter2hunter2\\\"}", "hunter2"),
            ("define( 'AUTH_KEY', 'hunter2 hunter2' );", "hunter2"),
            ("<password>hunter2hunter2</password>", "hunter2"),
            ("Authorization: Bearer hunter2hunter2hunter2", "hunter2"),
            ("Authorization: Basic aHVudGVyMjpodW50ZXIy", "aHVudGVy"),
            ("redis://:hunter2hunter2@host:6379/0", "hunter2"),
            ("postgres://u:hunter2@hunter2@host/db", "hunter2"),
        ] {
            let (got, report) = mask_secrets(input);
            assert_eq!(report.total, 1, "{input} -> {got}");
            assert!(!got.contains(secret), "{input} -> {got}");
        }
        assert_eq!(
            mask_secrets("- db_password: supersecret123  # old").0,
            "- db_password: [REDACTED:assignment]  # old"
        );
    }

    #[test]
    fn code_without_a_secret_stays_readable() {
        for input in [
            "    password: Option<String>,",
            "    token: SecretString",
            "  password: Optional[str]",
            "    apiKey: config.apiKey,",
            "TOKEN=$(cat /run/secrets/x)",
            "TOKEN=${GITHUB_TOKEN}",
            "TOKEN=$GITHUB_TOKEN",
            "TOKEN=${{ secrets.TOKEN }}",
            "secret: ${{ secrets.DEPLOY_KEY }}",
            "url_token = \"${USER}-${TOKEN}\"",
            "password = \"<your-password>\"",
            "token = getToken(user)",
            "bypass: something-long",
            "compass = northnorthwest",
            "    password=settings.password,",
            "    token=access_token,",
            "connect(user, password=db_password)",
            "self.token = other_token",
            "batch.token = (some_token *) malloc(n);",
            "--signing-key=/path/to/signing.key",
            "apiKey: \"OPENAI_API_KEY\"",
            "x_token: (node.x_token)",
            "supports bearer authentication-with-tokens",
            "if s == \"-----BEGIN PRIVATE KEY-----\" { go(); }\nif s == \"-----END PRIVATE KEY-----\" {}",
        ] {
            assert_eq!(mask_secrets(input).0, input);
        }
    }

    #[test]
    fn private_keys_are_masked_whole_and_keep_their_lines() {
        let body = "QUJDREVGR0hJSktMTU5PUA==";
        for (kind, end) in [
            ("RSA PRIVATE KEY", true),
            ("PGP PRIVATE KEY BLOCK", true),
            ("PRIVATE KEY", false),
        ] {
            let mut key = format!("a\n-----BEGIN {kind}-----\n{body}\n{body}\n");
            if end {
                key.push_str(&format!("-----END {kind}-----\n"));
            }
            key.push_str("after");
            let (got, _) = mask_secrets(&key);
            assert!(!got.contains(body), "{got}");
            assert_eq!(got.lines().count(), key.lines().count(), "{got}");
            assert!(got.ends_with("\nafter"), "{got}");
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
