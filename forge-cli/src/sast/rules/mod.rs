use crate::{Finding, Severity};
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

struct Rule {
    id: &'static str,
    severity: Severity,
    confidence: f64,
    title: &'static str,
    detail: &'static str,
    fix: &'static str,
}

impl Rule {
    fn finding(&self, path: &Path, line: usize) -> Finding {
        Finding {
            id: self.id.into(),
            severity: self.severity,
            confidence: self.confidence,
            title: self.title.into(),
            location: format!("{}:{line}", path.display()),
            detail: self.detail.into(),
            remediation: self.fix.into(),
        }
    }
}

const SQL: Rule = Rule {
    id: "SQL-001",
    severity: Severity::High,
    confidence: 0.80,
    title: "Possible dynamic SQL/NoSQL query",
    detail: "Query construction interpolates or concatenates potentially untrusted input.",
    fix: "Use parameterized SQL queries, bound variables, or safe query builders.",
};

const PROMPT: Rule = Rule {
    id: "LLM-001",
    severity: Severity::Medium,
    confidence: 0.65,
    title: "Potential untrusted input in privileged prompt",
    detail: "Untrusted request content appears in privileged LLM prompt construction.",
    fix: "Separate trusted system instructions from untrusted user data and validate tool calls.",
};

const SECRET: Rule = Rule {
    id: "SEC-001",
    severity: Severity::High,
    confidence: 0.75,
    title: "Possible hard-coded credential or secret",
    detail: "Credential-like variable or high-entropy secret literal detected in source code.",
    fix: "Remove the credential, rotate it if real, and load secrets from a secret manager or environment.",
};

const SECRET_TOKEN: Rule = Rule {
    id: "SEC-001",
    severity: Severity::Critical,
    confidence: 0.90,
    title: "Hard-coded API token or private key",
    detail: "Known secret token prefix or private key material found in source literal.",
    fix: "Revoke and rotate the exposed key immediately and store it outside source control.",
};

const EXEC_SINK: Rule = Rule {
    id: "EXEC-001",
    severity: Severity::Critical,
    confidence: 0.85,
    title: "Unsafe code execution or deserialization sink",
    detail: "Dynamic code evaluation, shell execution, or unsafe deserialization can lead to RCE.",
    fix: "Avoid eval/exec/shell=True/unsafe deserialization; use safe parsers and allowlisted operations.",
};

const OPEN_REDIRECT: Rule = Rule {
    id: "REDIR-001",
    severity: Severity::Medium,
    confidence: 0.75,
    title: "Potential open redirect",
    detail: "Redirect target appears dynamically constructed or derived from user input.",
    fix: "Validate redirect targets against an allowlist of trusted relative paths or origins.",
};

fn token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----)",
        )
        .expect("valid secret regex")
    })
}

fn sql_keyword_present(lower: &str) -> bool {
    [
        "select ", "insert ", "update ", "delete ", "from ", "where ",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn contains_tainted_var(text: &str, tainted: &HashSet<String>) -> bool {
    if tainted.is_empty() {
        return false;
    }
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| !tok.is_empty() && tainted.contains(tok))
}

fn is_untrusted_expr(lower: &str) -> bool {
    [
        "req.body",
        "req.query",
        "req.params",
        "req.headers",
        "req.cookies",
        "request.args",
        "request.json",
        "request.form",
        "request.values",
        "request.get_json",
        "request.query_params",
        "getparameter(",
        "r.url.query",
        "r.formvalue",
        "httpcontext.request",
    ]
    .iter()
    .any(|src| lower.contains(src))
}

fn has_dynamic_concat_or_interp(text: &str, lower: &str, tainted: &HashSet<String>) -> bool {
    let has_interp = lower.contains("f\"")
        || lower.contains("f'")
        || lower.contains("format(")
        || lower.contains("format!(")
        || lower.contains("sprintf(")
        || (text.contains('`') && text.contains("${"));
    if has_interp {
        return true;
    }
    if text.contains('+') && (contains_tainted_var(text, tainted) || is_untrusted_expr(lower)) {
        return true;
    }
    // Check string literal concatenated with an identifier (`"..." + ident` or `ident + "..."`)
    if (text.contains("\"+")
        || text.contains("+ \"")
        || text.contains("+\"")
        || text.contains("'+")
        || text.contains("+ '")
        || text.contains("+'"))
        && text.split('+').any(|part| {
            let trimmed = part.trim();
            !trimmed.is_empty()
                && !trimmed.starts_with('"')
                && !trimmed.starts_with('\'')
                && !trimmed.starts_with("process.env.")
        })
    {
        return true;
    }
    false
}

/// Inspects a single call expression (callee + flattened non-closure arguments).
pub fn inspect_call(
    path: &Path,
    line: usize,
    callee: &str,
    args: &str,
    tainted: &HashSet<String>,
    out: &mut Vec<Finding>,
) {
    let callee_lower = callee.to_ascii_lowercase();
    let args_lower = args.to_ascii_lowercase();
    let combined = format!("{callee} {args}");
    let combined_lower = format!("{callee_lower} {args_lower}");

    // 1. SQL & NoSQL injection
    let is_sql_callee = callee_lower.ends_with(".execute")
        || callee_lower.ends_with(".executemany")
        || callee_lower.ends_with(".query")
        || callee_lower.ends_with(".raw")
        || callee_lower.ends_with(".executequery")
        || callee_lower.ends_with(".executeupdate")
        || callee_lower.ends_with(".fromsqlraw")
        || callee_lower.ends_with(".exec")
        || callee_lower == "execute"
        || callee_lower == "query"
        || callee_lower.contains("sqlcommand");

    let is_parameterized = args_lower.contains("bind:")
        || args_lower.contains("bind :")
        || (args.contains('?') && args.contains(','))
        || (args.contains("$1") && args.contains(','));

    if is_sql_callee
        && !is_parameterized
        && (sql_keyword_present(&args_lower)
            || is_untrusted_expr(&args_lower)
            || contains_tainted_var(args, tainted))
        && (has_dynamic_concat_or_interp(args, &args_lower, tainted)
            || (!args.trim_start_matches('(').starts_with('"')
                && !args.trim_start_matches('(').starts_with('\'')
                && !args.trim_start_matches('(').starts_with('`')
                && contains_tainted_var(args, tainted)))
    {
        out.push(SQL.finding(path, line));
    }

    // NoSQL $where injection
    if (callee_lower.ends_with(".find") || callee_lower.ends_with(".findone"))
        && args_lower.contains("$where")
        && has_dynamic_concat_or_interp(args, &args_lower, tainted)
    {
        out.push(SQL.finding(path, line));
    }

    // 2. Unsafe execution & deserialization sinks
    let is_exec_callee = callee_lower == "eval"
        || callee_lower == "exec"
        || callee_lower == "function"
        || callee_lower.ends_with(".runincontext")
        || callee_lower.ends_with(".runinnewcontext")
        || callee_lower.ends_with(".runinthiscontext")
        || callee_lower == "os.system"
        || callee_lower.ends_with("pickle.loads")
        || callee_lower.ends_with("yaml.load")
        || callee_lower.ends_with("runtime.getruntime().exec")
        || callee_lower.ends_with("process.start")
        || callee_lower.ends_with("binaryformatter.deserialize")
        || ((callee_lower.contains("child_process") || callee_lower.ends_with(".execsync"))
            && (callee_lower.ends_with(".exec") || callee_lower.ends_with(".execsync")))
        || (callee_lower.contains("subprocess.") && args_lower.contains("shell=true"));

    let is_safe_yaml = callee_lower.ends_with("yaml.load") && args_lower.contains("safeloader");
    let is_static_literal_only = {
        let inner = args
            .trim()
            .trim_start_matches('(')
            .trim_end_matches(')')
            .trim();
        (inner.starts_with('"') && inner.ends_with('"') && !inner.contains("${"))
            || (inner.starts_with('\'') && inner.ends_with('\'') && !inner.contains("${"))
    };
    if is_exec_callee && !is_safe_yaml && !(callee_lower == "eval" && is_static_literal_only) {
        out.push(EXEC_SINK.finding(path, line));
    }

    // 3. Open Redirect
    if callee_lower == "redirect"
        || callee_lower.ends_with(".redirect")
        || callee_lower.ends_with(".sendredirect")
    {
        let inner = args
            .trim()
            .trim_start_matches('(')
            .trim_end_matches(')')
            .trim();
        let inner_lower = inner.to_ascii_lowercase();
        let is_const_base_path = inner_lower.starts_with("process.env.")
            && inner.contains('+')
            && inner.split('+').skip(1).all(|seg| {
                let s = seg.trim();
                (s.starts_with('\'') || s.starts_with('"')) && s.len() > 2
            });
        let is_safe_new_url = (inner_lower.contains("new url ( \"/")
            || inner_lower.contains("new url ( '/")
            || inner_lower.contains("new url(\"/")
            || inner_lower.contains("new url('/"))
            && !is_untrusted_expr(&inner_lower)
            && !contains_tainted_var(inner, tainted);
        if !inner.is_empty()
            && !is_static_literal_only
            && !is_const_base_path
            && !is_safe_new_url
            && (contains_tainted_var(inner, tainted)
                || is_untrusted_expr(&inner_lower)
                || inner_lower.contains("tourl")
                || inner_lower.contains("redirecturl")
                || inner_lower.contains("returnurl")
                || inner_lower.contains("nexturl"))
        {
            out.push(OPEN_REDIRECT.finding(path, line));
        }
    }

    // 4. LLM Prompt Injection
    if (combined_lower.contains("openai")
        || combined_lower.contains("messages")
        || combined_lower.contains("systemprompt")
        || combined_lower.contains("chatcompletion"))
        && (combined_lower.contains("system") || combined_lower.contains("developer"))
        && (is_untrusted_expr(&combined_lower) || contains_tainted_var(&combined, tainted))
    {
        out.push(PROMPT.finding(path, line));
    }
}

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn unquote_literal(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    for quote in ['"', '\'', '`'] {
        if trimmed.len() >= 2 && trimmed.starts_with(quote) && trimmed.ends_with(quote) {
            return Some(&trimmed[1..trimmed.len() - 1]);
        }
    }
    None
}

fn is_credential_identifier(key_lower: &str) -> bool {
    let leaf = key_lower
        .rsplit(['.', ':', '/'])
        .next()
        .unwrap_or(key_lower)
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    if [
        "type",
        "status",
        "message",
        "msg",
        "error",
        "title",
        "label",
        "placeholder",
        "description",
        "name",
        "hint",
        "route",
        "path",
        "field",
        "column",
    ]
    .contains(&leaf)
    {
        return false;
    }
    [
        "password",
        "passwd",
        "api_key",
        "apikey",
        "secret_key",
        "secretkey",
        "access_token",
        "auth_token",
        "private_key",
        "privatekey",
        "jwt_secret",
        "client_secret",
        "db_password",
        "signing_key",
    ]
    .iter()
    .any(|pat| leaf == *pat || leaf.ends_with(pat))
}

fn looks_like_placeholder_or_prose(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    if val.len() < 8
        || lower.contains(' ')
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("select ")
        || lower.contains("changeme")
        || lower.contains("placeholder")
        || lower.contains("your_")
        || lower.contains("<your")
        || val.chars().all(|c| c == '*')
        || val.chars().all(|c| c == 'x' || c == 'X')
    {
        return true;
    }
    // Ignore snake_case enum/error identifiers without digits (e.g. "password_reset_token_invalid")
    if val.contains('_')
        && !val.chars().any(|c| c.is_ascii_digit())
        && val.chars().all(|c| c.is_ascii_lowercase() || c == '_')
    {
        return true;
    }
    false
}

/// Inspects a single key-value pair or variable assignment for hardcoded secrets/tokens.
pub fn inspect_secret_assignment(
    path: &Path,
    line: usize,
    lhs: &str,
    rhs: &str,
    out: &mut Vec<Finding>,
) {
    let Some(val) = unquote_literal(rhs) else {
        return;
    };
    if token_regex().is_match(val) {
        out.push(SECRET_TOKEN.finding(path, line));
        return;
    }
    let lhs_lower = lhs.trim().to_ascii_lowercase();
    if is_credential_identifier(&lhs_lower) && !looks_like_placeholder_or_prose(val) {
        out.push(SECRET.finding(path, line));
        return;
    }
    // High-entropy token-like literal on non-UI assignments (e.g. token = "...")
    if (lhs_lower.contains("secret") || lhs_lower.contains("token") || lhs_lower.contains("key"))
        && val.len() >= 20
        && !val.contains(' ')
        && !val.contains('/')
        && !val.contains('.')
        && shannon_entropy(val) >= 3.8
    {
        out.push(SECRET.finding(path, line));
    }
}

/// Line-based fallback inspection for governance content checks on non-AST files (e.g. `.env`).
pub fn inspect_raw_line(path: &Path, line: usize, raw: &str, out: &mut Vec<Finding>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
        return;
    }
    if token_regex().is_match(trimmed) {
        out.push(SECRET_TOKEN.finding(path, line));
        return;
    }
    if let Some((lhs, rhs)) = trimmed.split_once('=').or_else(|| trimmed.split_once(':')) {
        let rhs_clean = rhs.trim().trim_end_matches(';').trim();
        if unquote_literal(rhs_clean).is_some() {
            inspect_secret_assignment(path, line, lhs, rhs_clean, out);
        } else if is_credential_identifier(&lhs.to_ascii_lowercase()) && rhs_clean.len() >= 8 {
            out.push(SECRET.finding(path, line));
        }
    }
}
