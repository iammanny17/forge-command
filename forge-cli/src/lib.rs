pub mod cmd;
pub mod dast;
pub mod governance;
pub mod risk;
pub mod sast;
mod severity_counts;
pub mod ui;

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    /// Returns the specification-defined risk penalty weight for this severity.
    pub fn weight(self) -> f64 {
        match self {
            Self::Critical => 25.0,
            Self::High => 15.0,
            Self::Medium => 8.0,
            Self::Low => 2.0,
            Self::Info => 0.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub confidence: f64,
    pub title: String,
    pub location: String,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub parse_errors: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpBaseline {
    pub status: u16,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StressReport {
    pub target_rps: usize,
    pub achieved_rps: f64,
    pub total_requests: usize,
    pub success_count: usize,
    pub error_5xx_count: usize,
    pub error_429_count: usize,
    pub other_error_count: usize,
    pub p50_ms: u128,
    pub p95_ms: u128,
    pub max_ms: u128,
    pub degraded_below_target: bool,
    pub breaking_rps: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtestReport {
    pub target: String,
    pub baseline: HttpBaseline,
    pub findings: Vec<Finding>,
    pub stress: Option<StressReport>,
    #[serde(default)]
    pub confirmed_categories: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DastOptions {
    pub rps: Option<usize>,
    pub requests: Option<usize>,
    pub auth_header: Option<String>,
    pub alt_auth_header: Option<String>,
    pub llm_endpoint: bool,
    pub skip_stress: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GradeReport {
    pub grade: char,
    pub score: u8,
    pub findings: usize,
    pub coverage_note: String,
    #[serde(default)]
    pub coverage_mode: String,
    #[serde(default)]
    pub confirmed_exploitable: usize,
    #[serde(default)]
    pub stress_penalty: u8,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    pub scan: ScanConfig,
    pub dast: DastConfig,
    pub governance: GovernanceConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ScanConfig {
    pub max_file_bytes: u64,
    pub exclude: Vec<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: 1_048_576,
            exclude: vec!["node_modules".into(), "target".into(), "dist".into()],
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DastConfig {
    pub max_requests: usize,
    pub max_concurrency: usize,
    pub timeout_ms: u64,
    pub target_rps: usize,
    pub allow_hosts: Vec<String>,
}

impl Default for DastConfig {
    fn default() -> Self {
        Self {
            max_requests: 60,
            max_concurrency: 8,
            timeout_ms: 2000,
            target_rps: 100,
            allow_hosts: vec!["localhost".into(), "127.0.0.1".into(), "[::1]".into()],
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct GovernanceConfig {
    pub allowed_paths: Vec<String>,
    pub blocked_paths: Vec<String>,
    pub blocked_commands: Vec<String>,
    pub scan_content: bool,
    pub rego_policies: Vec<String>,
}

impl Default for GovernanceConfig {
    fn default() -> Self {
        Self {
            allowed_paths: vec!["src".into(), "tests".into()],
            blocked_paths: vec![
                ".env".into(),
                ".env.*".into(),
                "*.pem".into(),
                "*.key".into(),
                "id_rsa".into(),
                "id_ed25519".into(),
            ],
            blocked_commands: vec![
                "rm -rf".into(),
                "git push --force".into(),
                "curl | sh".into(),
                "wget | sh".into(),
            ],
            scan_content: true,
            rego_policies: vec![],
        }
    }
}

pub fn load_config(path: &Path) -> Result<Config, String> {
    Ok(read_config(path).transpose()?.unwrap_or_default())
}

pub fn load_cli_config(path: Option<&Path>) -> Result<Config, String> {
    if let Some(path) = path {
        return read_config(path)
            .ok_or_else(|| format!("config {}: file not found", path.display()))?;
    }

    for name in [".forgerc.yaml", ".forgec.yaml"] {
        if let Some(config) = read_config(Path::new(name)) {
            return config;
        }
    }
    Ok(Config::default())
}

/// Loads `.agent-governance.yaml` if present when no explicit `--config` was given.
pub fn load_governance_config(
    explicit_config: Option<&Path>,
    base: &GovernanceConfig,
) -> Result<GovernanceConfig, String> {
    if explicit_config.is_some() {
        return Ok(base.clone());
    }
    let agent_path = Path::new(".agent-governance.yaml");
    match std::fs::read_to_string(agent_path) {
        Ok(contents) => {
            #[derive(Deserialize)]
            struct Wrapped {
                governance: Option<GovernanceConfig>,
            }
            if let Ok(wrapped) = serde_saphyr::from_str::<Wrapped>(&contents) {
                if let Some(gov) = wrapped.governance {
                    return Ok(gov);
                }
            }
            serde_saphyr::from_str::<GovernanceConfig>(&contents)
                .map_err(|error| format!("config {}: {error}", agent_path.display()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(base.clone()),
        Err(error) => Err(format!("config {}: {error}", agent_path.display())),
    }
}

fn read_config(path: &Path) -> Option<Result<Config, String>> {
    let result = match std::fs::read_to_string(path) {
        Ok(contents) => serde_saphyr::from_str(&contents)
            .map_err(|error| format!("config {}: {error}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => Err(format!("config {}: {error}", path.display())),
    };
    Some(result)
}
