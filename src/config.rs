use serde::Deserialize;
use std::path::Path;

#[derive(Clone, Debug, Deserialize)]
pub struct RulesSource {
    pub url: String,
    pub pubkey: String,
    #[serde(default = "default_cache_dir")]
    pub cache_dir: String,
}

fn default_cache_dir() -> String {
    ".give-af-cache".to_string()
}

#[derive(Clone, Debug, Deserialize)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_upstream")]
    pub upstream: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    #[serde(default = "default_transport")]
    pub transport: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_rules_dir")]
    pub rules_dir: String,
    #[serde(default)]
    pub rules_source: Option<RulesSource>,
    #[serde(default)]
    pub metrics_addr: Option<String>,
    #[serde(default = "default_family")]
    pub family: String,
    #[serde(default)]
    pub plugins: Vec<String>,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

fn default_listen() -> String { "127.0.0.1:25565".to_string() }
fn default_upstream() -> String { "127.0.0.1:25566".to_string() }
fn default_protocol() -> String { "minecraft".to_string() }
fn default_transport() -> String { "tcp".to_string() }
fn default_mode() -> String { "client".to_string() }
fn default_rules_dir() -> String { "rules".to_string() }
fn default_family() -> String { "any".to_string() }
fn default_log_level() -> String { "info".to_string() }

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            upstream: default_upstream(),
            protocol: default_protocol(),
            transport: default_transport(),
            mode: default_mode(),
            rules_dir: default_rules_dir(),
            rules_source: None,
            metrics_addr: None,
            family: default_family(),
            plugins: Vec::new(),
            log_level: default_log_level(),
        }
    }
}

pub fn load(path: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_fields() {
        let c: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(c.mode, "client");
        assert_eq!(c.transport, "tcp");
        assert_eq!(c.family, "any");
        assert!(c.metrics_addr.is_none());
        let c: Config = serde_json::from_str(r#"{"family":"ipv6","metrics_addr":"[::1]:9100","mode":"server"}"#).unwrap();
        assert_eq!(c.family, "ipv6");
        assert_eq!(c.metrics_addr.as_deref(), Some("[::1]:9100"));
        assert_eq!(c.mode, "server");
    }
}
