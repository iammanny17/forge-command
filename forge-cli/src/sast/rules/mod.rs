use crate::{Finding, Severity};
use std::path::Path;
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
    confidence: 0.65,
    title: "Possible dynamic SQL query",
    detail:
        "Query construction may include untrusted input; requires manual data-flow verification.",
    fix: "Use parameterized SQL queries and bound variables.",
};

const PROMPT: Rule = Rule {
    id: "LLM-001",
    severity: Severity::Medium,
    confidence: 0.45,
    title: "Potential untrusted input in privileged prompt",
    detail: "Untrusted request content appears near privileged prompt construction.",
    fix: "Separate trusted instructions from untrusted data and validate tool actions.",
};

const SECRET: Rule = Rule {
    id: "SEC-001",
    severity: Severity::High,
    confidence: 0.55,
    title: "Possible hard-coded credential",
    detail: "Credential-like variable assigned a string literal.",
    fix: "Remove the credential, rotate it if real, and use a secret manager.",
};

pub fn inspect(path: &Path, line: usize, code: &str, out: &mut Vec<Finding>) {
    let lower = code.to_lowercase();
    // Deliberately narrow heuristics to reduce noisy matches.
    if (lower.contains("execute(") || lower.contains("query("))
        && (lower.contains("f\"")
            || lower.contains("f'")
            || lower.contains("format(")
            || lower.contains("${")
            || lower.contains("+ req.")
            || lower.contains("+ request."))
    {
        out.push(SQL.finding(path, line));
    }
    if (lower.contains("openai") || lower.contains("messages") || lower.contains("prompt"))
        && (lower.contains("req.body")
            || lower.contains("request.args")
            || lower.contains("request.json"))
        && (lower.contains("system") || lower.contains("developer"))
    {
        out.push(PROMPT.finding(path, line));
    }
    if (lower.contains("api_key") || lower.contains("secret_key") || lower.contains("password"))
        && (code.contains('"') || code.contains('\''))
        && (code.contains('=') || code.contains(':'))
    {
        // Literal value check; does not report environment-variable references.
        let literal = code
            .split_once('=')
            .map(|(_, v)| v.trim())
            .or_else(|| code.split_once(':').map(|(_, v)| v.trim()))
            .unwrap_or("");
        if (literal.starts_with('"') || literal.starts_with('\'')) && literal.len() > 10 {
            out.push(SECRET.finding(path, line));
        }
    }
}
