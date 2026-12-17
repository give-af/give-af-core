use give_af::{config, log, netutil, plugin, pqc, proxy, remote, rules, udp_proxy};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn print_usage() {
    eprintln!(
        "usage: give-af [--config <config.json>]\n\
         \x20      give-af keygen --out <prefix>\n\
         \x20      give-af sign <bundle-dir> --key <prefix>.sec.hex\n\
         \x20      give-af verify <bundle-dir> --pubkey <hex>"
    );
}

fn opt_value(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1).cloned())
}

fn write_text_file(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    use std::io::Write;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let out = opt_value(args, "--out").ok_or("missing --out <prefix>")?;
    let kp = pqc::generate_keypair();
    let pub_path = format!("{out}.pub.hex");
    let sec_path = format!("{out}.sec.hex");
    write_text_file(Path::new(&pub_path), &pqc::public_key_hex(&kp), 0o644)?;
    write_text_file(Path::new(&sec_path), &pqc::secret_seed_hex(&kp), 0o600)?;
    // enforce 0600 even if the file already existed with looser permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(Path::new(&sec_path), std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {sec_path}: {e}"))?;
    }
    println!("ML-DSA-65 keypair generated\npublic key ({pub_path}):\n{}\nsecret key: {sec_path} (keep private!)", pqc::public_key_hex(&kp));
    Ok(())
}

fn cmd_sign(args: &[String]) -> Result<(), String> {
    let bundle = args.iter().find(|a| !a.starts_with("--")).cloned().ok_or("missing <bundle-dir>")?;
    let key_path = opt_value(args, "--key").ok_or("missing --key <file>")?;
    let seed_hex = std::fs::read_to_string(&key_path).map_err(|e| format!("read {key_path}: {e}"))?;
    let kp = pqc::keypair_from_seed_hex(&seed_hex)?;
    remote::sign_bundle(Path::new(&bundle), &kp)?;
    println!("signed {bundle}: wrote {} + {}", remote::MANIFEST_NAME, remote::SIG_NAME);
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let bundle = args.iter().find(|a| !a.starts_with("--")).cloned().ok_or("missing <bundle-dir>")?;
    let pubkey = opt_value(args, "--pubkey").ok_or("missing --pubkey <hex>")?;
    remote::verify_bundle(Path::new(&bundle), &pubkey)?;
    println!("OK: {bundle} verified against pinned ML-DSA-65 key");
    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(cmd) = args.first() {
        if !cmd.starts_with("--") {
            let rest = &args[1..];
            let r = match cmd.as_str() {
                "keygen" => cmd_keygen(rest),
                "sign" => cmd_sign(rest),
                "verify" => cmd_verify(rest),
                _ => {
                    eprintln!("unknown command: {cmd}");
                    print_usage();
                    std::process::exit(2);
                }
            };
            if let Err(e) = r {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
            return;
        }
    }

    let mut config_path = PathBuf::from("config.json");
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--config" {
            i += 1;
            if i >= args.len() {
                eprintln!("missing value for --config");
                std::process::exit(2);
            }
            config_path = PathBuf::from(&args[i]);
        } else if args[i] == "--help" {
            print_usage();
            return;
        }
        i += 1;
    }

    if let Err(e) = run(&config_path).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run(config_path: &Path) -> Result<(), String> {
    let cfg = config::load(config_path)?;
    if cfg.log_level == "debug" {
        log::set_level(log::Level::Debug);
    }

    let mut rules_base = PathBuf::from(&cfg.rules_dir);
    let rules = if let Some(src) = &cfg.rules_source {
        log::info(format_args!("fetching signed ruleset from {}", src.url));
        remote::fetch_and_verify(&src.url, &src.pubkey, Path::new(&src.cache_dir))?;
        log::info(format_args!("signature + file hashes verified (ML-DSA-65)"));
        rules_base = PathBuf::from(&src.cache_dir);
        rules::load_dir(&rules_base)?
    } else {
        rules::load_dir(&rules_base)?
    };
    if rules.is_empty() {
        return Err("no rulesets (*.json) found".to_string());
    }
    for r in &rules {
        log::info(format_args!("loaded ruleset '{}' (protocol={})", r.name, r.protocol));
    }
    let rules = select_rules(rules, &cfg.protocol);

    let max_plugins = 16;
    let mut plugins = plugin::load_dir(&rules_base.join("libs"));
    for p in &plugins {
        log::info(format_args!("loaded rule library '{}' from bundle", p.name()));
    }
    for p in &cfg.plugins {
        if plugins.len() >= max_plugins {
            return Err("too many plugins".to_string());
        }
        let pl = plugin::Plugin::load(Path::new(p))?;
        log::info(format_args!("loaded plugin '{}'", pl.name()));
        plugins.push(pl);
    }

    let family = netutil::parse_family(&cfg.family)?;
    if let Some(maddr) = &cfg.metrics_addr {
        let addr = netutil::parse_addr_checked(maddr, family)?;
        if !addr.ip().is_loopback() {
            log::warn(format_args!("metrics endpoint on non-loopback {addr} is unauthenticated — metrics are readable by anyone who can reach it"));
        }
        tokio::spawn(async move {
            let _ = metrics_start(addr).await;
        });
    }

    let rules = Arc::new(rules);
    let plugins = Arc::new(plugins);
    if cfg.transport == "udp" {
        udp_proxy::run(&cfg, rules, plugins, family).await
    } else {
        proxy::run(&cfg, rules, plugins, family).await
    }
}

async fn metrics_start(addr: std::net::SocketAddr) -> std::io::Result<()> {
    give_af::metrics::start_server(addr).await
}

/// Only one ruleset is active per proxy instance: the one whose `protocol`
/// matches the configured protocol, else the first (with a warning).
fn select_rules(mut rules: Vec<rules::Rules>, protocol: &str) -> Vec<rules::Rules> {
    let pos = rules.iter().position(|r| r.protocol == protocol);
    match pos {
        Some(0) => {}
        Some(i) => {
            log::info(format_args!("activating ruleset '{}' for protocol '{protocol}'", rules[i].name));
            rules.swap(0, i);
        }
        None => {
            log::warn(format_args!(
                "no ruleset with protocol '{protocol}'; falling back to '{}'",
                rules[0].name
            ));
        }
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_rules_prefers_matching_protocol() {
        let mk = |name: &str, proto: &str| rules::Rules {
            name: name.into(),
            protocol: proto.into(),
            ..serde_json::from_str::<rules::Rules>(r#"{"name":"x"}"#).unwrap()
        };
        let rs = vec![mk("a", "minecraft"), mk("b", "raknet")];
        let out = select_rules(rs, "raknet");
        assert_eq!(out[0].name, "b");
        let rs = vec![mk("a", "minecraft")];
        let out = select_rules(rs, "quake3");
        assert_eq!(out[0].name, "a"); // fallback keeps first
    }
}
