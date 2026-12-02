use crate::Finding;
use std::collections::HashSet;
use std::path::Path;
use tree_sitter::{Language, Node, Parser};

fn language(ext: &str) -> Option<Language> {
    Some(match ext {
        "py" => tree_sitter_python::LANGUAGE.into(),
        "js" | "jsx" => tree_sitter_javascript::LANGUAGE.into(),
        "ts" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        "tsx" => tree_sitter_typescript::LANGUAGE_TSX.into(),
        "go" => tree_sitter_go::LANGUAGE.into(),
        "cpp" | "cc" | "cxx" | "hpp" | "h" => tree_sitter_cpp::LANGUAGE.into(),
        "java" => tree_sitter_java::LANGUAGE.into(),
        "cs" => tree_sitter_c_sharp::LANGUAGE.into(),
        "swift" => tree_sitter_swift::LANGUAGE.into(),
        "kt" | "kts" => tree_sitter_kotlin_ng::LANGUAGE.into(),
        "rs" => tree_sitter_rust::LANGUAGE.into(),
        _ => return None,
    })
}

fn is_function_scope(kind: &str) -> bool {
    matches!(
        kind,
        "function_definition"
            | "function_declaration"
            | "arrow_function"
            | "function_expression"
            | "method_definition"
            | "method_declaration"
            | "lambda"
            | "closure_expression"
            | "function_item"
    )
}

fn is_call_node(kind: &str) -> bool {
    matches!(
        kind,
        "call"
            | "call_expression"
            | "method_invocation"
            | "invocation_expression"
            | "object_creation_expression"
    )
}

fn is_assignment_or_pair(kind: &str) -> bool {
    matches!(
        kind,
        "assignment"
            | "assignment_expression"
            | "augmented_assignment"
            | "variable_declarator"
            | "short_var_decl"
            | "pair"
            | "property_assignment"
            | "dictionary_entry"
            | "let_declaration"
            | "field_declaration"
            | "property_declaration"
            | "init_declarator"
    )
}

fn has_untrusted_source(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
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
        "process.argv",
        "os.args",
        "std::env::args",
    ]
    .iter()
    .any(|s| lower.contains(s))
}

fn references_tainted(text: &str, tainted: &HashSet<String>) -> bool {
    if tainted.is_empty() {
        return false;
    }
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| !tok.is_empty() && tainted.contains(tok))
}

fn collect_non_closure_args(node: Node<'_>, bytes: &[u8], out: &mut String) {
    if is_function_scope(node.kind()) {
        return;
    }
    if node.named_child_count() == 0 {
        if let Ok(text) = node.utf8_text(bytes) {
            if !out.is_empty() && !out.ends_with(['.', '(', '[', ':', '!', '?']) {
                out.push(' ');
            }
            out.push_str(text);
        }
        return;
    }
    if node.kind() == "string"
        || node.kind() == "template_string"
        || node.kind() == "string_literal"
        || node.kind() == "interpreted_string_literal"
    {
        if let Ok(text) = node.utf8_text(bytes) {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(text);
        }
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if !is_function_scope(child.kind()) {
            if child.named_child_count() == 0 && !child.is_named() {
                if let Ok(op) = child.utf8_text(bytes) {
                    out.push_str(op);
                }
            } else {
                collect_non_closure_args(child, bytes, out);
            }
        }
    }
}

fn split_assignment<'a>(node: Node<'_>, bytes: &'a [u8]) -> Option<(&'a str, &'a str)> {
    let mut named = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if !matches!(
            child.kind(),
            "type_annotation"
                | "comment"
                | "modifiers"
                | "visibility_modifier"
                | "value_binding_pattern"
                | "binding_pattern_kind"
                | "mutable_specifier"
        ) {
            named.push(child);
        }
    }
    if named.len() == 2 {
        let lhs = named[0].utf8_text(bytes).ok()?;
        let rhs = named[1].utf8_text(bytes).ok()?;
        return Some((lhs, rhs));
    }
    let raw = node.utf8_text(bytes).ok()?;
    raw.split_once('=').or_else(|| raw.split_once(':'))
}

fn extract_call_parts(node: Node<'_>, bytes: &[u8]) -> Option<(String, String)> {
    let mut callee = String::new();
    let mut args = String::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if matches!(
            child.kind(),
            "arguments" | "argument_list" | "value_arguments"
        ) {
            collect_non_closure_args(child, bytes, &mut args);
        } else if args.is_empty() {
            if let Ok(text) = child.utf8_text(bytes) {
                if !callee.is_empty() {
                    callee.push('.');
                }
                callee.push_str(text);
            }
        }
    }
    if callee.is_empty() {
        return None;
    }
    Some((callee, args))
}

fn walk(
    node: Node<'_>,
    path: &Path,
    bytes: &[u8],
    scopes: &mut Vec<HashSet<String>>,
    findings: &mut Vec<Finding>,
) {
    let pushed = is_function_scope(node.kind());
    if pushed {
        let inherited = scopes.last().cloned().unwrap_or_default();
        scopes.push(inherited);
    }

    if node.is_named() {
        let line = node.start_position().row + 1;
        if is_assignment_or_pair(node.kind()) {
            if let Some((lhs, rhs)) = split_assignment(node, bytes) {
                let current_tainted = scopes.last().expect("root scope always exists");
                if has_untrusted_source(rhs) || references_tainted(rhs, current_tainted) {
                    if let Some(scope) = scopes.last_mut() {
                        for ident in lhs.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                            if !ident.is_empty()
                                && ident
                                    .chars()
                                    .next()
                                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                            {
                                scope.insert(ident.to_string());
                            }
                        }
                    }
                }
                crate::sast::rules::inspect_secret_assignment(path, line, lhs, rhs, findings);
            }
        } else if is_call_node(node.kind()) {
            if let Some((callee, args)) = extract_call_parts(node, bytes) {
                let current_tainted = scopes.last().expect("root scope always exists");
                crate::sast::rules::inspect_call(
                    path,
                    line,
                    &callee,
                    &args,
                    current_tainted,
                    findings,
                );
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk(child, path, bytes, scopes, findings);
    }

    if pushed {
        scopes.pop();
    }
}

/// Parses `source` with Tree-sitter for `path` and returns `(findings, has_parse_error)`.
pub fn analyze(path: &Path, source: &str) -> (Vec<Finding>, bool) {
    let ext = path.extension().and_then(|x| x.to_str()).unwrap_or("");
    let Some(lang) = language(ext) else {
        return (vec![], false);
    };
    let mut parser = Parser::new();
    if parser.set_language(&lang).is_err() {
        return (vec![], true);
    }
    let Some(tree) = parser.parse(source, None) else {
        return (vec![], true);
    };
    let mut findings = vec![];
    let mut scopes = vec![HashSet::new()];
    walk(
        tree.root_node(),
        path,
        source.as_bytes(),
        &mut scopes,
        &mut findings,
    );
    findings.sort_by(|a, b| a.location.cmp(&b.location).then(a.id.cmp(&b.id)));
    findings.dedup_by(|a, b| a.location == b.location && a.id == b.id);
    (findings, tree.root_node().has_error())
}
