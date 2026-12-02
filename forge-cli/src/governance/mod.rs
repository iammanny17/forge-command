use crate::{sast, GovernanceConfig, Severity};
use std::path::Path;

fn matches_blocked_pattern(path: &Path, pattern: &str) -> bool {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let pat = pattern.to_ascii_lowercase();
    if let Some(prefix) = pat.strip_suffix(".*") {
        return file_name == prefix || file_name.starts_with(&format!("{prefix}."));
    }
    if let Some(suffix) = pat.strip_prefix('*') {
        return file_name.ends_with(suffix);
    }
    path.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(&pat))
    }) || file_name == pat
}

fn inspect_proposed_content(path: &Path, content: &str) -> Result<(), String> {
    let (mut findings, _) = sast::taint_engine::analyze(path, content);
    if findings.is_empty() {
        for (idx, line) in content.lines().enumerate() {
            sast::rules::inspect_raw_line(path, idx + 1, line, &mut findings);
        }
    }
    if let Some(violation) = findings
        .into_iter()
        .find(|f| matches!(f.severity, Severity::Critical | Severity::High))
    {
        return Err(format!(
            "DENY: proposed content triggers [{}] {} at {}",
            violation.id, violation.title, violation.location
        ));
    }
    Ok(())
}

fn evaluate_rego(
    file: Option<&Path>,
    content: Option<&str>,
    command: Option<&str>,
    policies: &[String],
) -> Result<(), String> {
    if policies.is_empty() {
        return Ok(());
    }
    let mut engine = regorus::Engine::new();
    for policy_path in policies {
        engine
            .add_policy_from_file(policy_path)
            .map_err(|e| format!("DENY: failed to load Rego policy {policy_path}: {e}"))?;
    }
    let input = serde_json::json!({
        "file": file.map(|p| p.display().to_string()).unwrap_or_default(),
        "command": command.unwrap_or_default(),
        "content": content.unwrap_or_default(),
    });
    engine
        .set_input_json(&input.to_string())
        .map_err(|e| format!("DENY: invalid Rego input: {e}"))?;

    match engine.eval_rule("data.forge.deny".into()) {
        Ok(regorus::Value::Bool(true)) => {
            return Err("DENY: rejected by OPA Rego policy (data.forge.deny)".into());
        }
        Ok(regorus::Value::Array(items)) if !items.is_empty() => {
            return Err(format!("DENY: OPA Rego policy violation: {:?}", items));
        }
        Ok(regorus::Value::Set(items)) if !items.is_empty() => {
            return Err(format!("DENY: OPA Rego policy violation: {:?}", items));
        }
        Ok(_) => {}
        Err(e) => {
            return Err(format!("DENY: OPA Rego evaluation error: {e}"));
        }
    }
    if let Ok(regorus::Value::Bool(false)) = engine.eval_rule("data.forge.allow".into()) {
        return Err("DENY: rejected by OPA Rego policy (data.forge.allow == false)".into());
    }
    Ok(())
}

/// Evaluates path and command governance rules without proposed content.
pub fn check(
    file: Option<&Path>,
    command: Option<&str>,
    cfg: &GovernanceConfig,
) -> Result<(), String> {
    check_with_content(file, None, command, cfg)
}

/// Evaluates path, proposed content, command, and optional OPA Rego policies.
pub fn check_with_content(
    file: Option<&Path>,
    content: Option<&str>,
    command: Option<&str>,
    cfg: &GovernanceConfig,
) -> Result<(), String> {
    if let Some(path) = file {
        if path.is_absolute()
            || path.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::Prefix(_)
                )
            })
        {
            return Err("DENY: absolute paths and parent traversal are forbidden".into());
        }
        if cfg
            .blocked_paths
            .iter()
            .any(|pattern| matches_blocked_pattern(path, pattern))
        {
            return Err(format!(
                "DENY: sensitive path '{}' is blocked by policy",
                path.display()
            ));
        }
        if !cfg.allowed_paths.is_empty()
            && !cfg
                .allowed_paths
                .iter()
                .any(|prefix| path.starts_with(prefix))
        {
            return Err("DENY: path outside allowed prefixes".into());
        }
        if cfg.scan_content {
            if let Some(text) = content {
                inspect_proposed_content(path, text)?;
            } else if path.is_file() {
                if let Ok(meta) = std::fs::metadata(path) {
                    if meta.len() <= 262_144 {
                        if let Ok(text) = std::fs::read_to_string(path) {
                            inspect_proposed_content(path, &text)?;
                        }
                    }
                }
            }
        }
    } else if cfg.scan_content {
        if let Some(text) = content {
            inspect_proposed_content(Path::new("proposed.txt"), text)?;
        }
    }

    if let Some(cmd) = command {
        let normalized = cmd.to_ascii_lowercase();
        if cfg
            .blocked_commands
            .iter()
            .any(|blocked| normalized.contains(&blocked.to_ascii_lowercase()))
        {
            return Err("DENY: blocked command pattern".into());
        }
    }

    evaluate_rego(file, content, command, &cfg.rego_policies)?;
    Ok(())
}
