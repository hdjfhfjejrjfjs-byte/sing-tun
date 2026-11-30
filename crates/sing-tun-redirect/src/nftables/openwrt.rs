//! OpenWrt `fw4` hook compatibility (`redirect_nftables_rules_openwrt.go` 1:1 port).

use std::fs;
use std::path::Path;
use std::process::Command;

use sing_tun_core::{Result, TunError};

/// Returns the `/etc/nftables.d/0-<table_name>-auto-redirect.nft` file path.
pub fn openwrt_fw4_rule_path(table_name: &str) -> String {
    format!("/etc/nftables.d/0-{table_name}-auto-redirect.nft")
}

/// Renders the exact OpenWrt `fw4` include snippet for `table_name` and `tun_name`.
pub fn render_openwrt_fw4_rules(table_name: &str, tun_name: &str) -> String {
    format!(
        "chain input {{\n\
\ttype filter hook input priority filter; policy accept;\n\
\tiifname \"{tun_name}\" counter accept comment \"!{table_name}: Accept traffic from tun\"\n\
\toifname \"{tun_name}\" counter accept comment \"!{table_name}: Accept traffic from tun\"\n\
}}\n\
chain forward {{\n\
\ttype filter hook forward priority filter; policy accept;\n\
\tiifname \"{tun_name}\" counter accept comment \"!{table_name}: Accept traffic from tun\"\n\
\toifname \"{tun_name}\" counter accept comment \"!{table_name}: Accept traffic from tun\"\n\
}}\n"
    )
}

/// Locates an executable in `PATH` without spawning a shell.
pub fn look_path(binary: &str) -> Option<String> {
    if binary.contains('/') {
        let p = Path::new(binary);
        if p.is_file() {
            return Some(binary.to_string());
        }
        return None;
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

/// Configures or cleans up OpenWrt `fw4` compatibility rules when `fw4_table_present` is true
/// and `fw4` exists in `PATH`.
pub fn configure_openwrt_firewall4(
    fw4_table_present: bool,
    table_name: &str,
    tun_name: &str,
    cleanup: bool,
) -> Result<()> {
    if !fw4_table_present {
        return Ok(());
    }
    let Some(fw4_path) = look_path("fw4") else {
        return Ok(());
    };
    let rule_path = openwrt_fw4_rule_path(table_name);
    if !cleanup {
        let content = render_openwrt_fw4_rules(table_name, tun_name);
        fs::write(&rule_path, content.as_bytes())
            .map_err(|e| TunError::other(format!("write fw4 rules: {e}")))?;
    } else if !Path::new(&rule_path).exists() {
        return Ok(());
    } else {
        fs::remove_file(&rule_path)
            .map_err(|e| TunError::other(format!("clean fw4 rules: {e}")))?;
    }

    let output = Command::new(&fw4_path)
        .arg("reload")
        .output()
        .map_err(|e| TunError::other(format!("reload fw4 rules: {e}")))?;
    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TunError::other(format!(
            "reload fw4 rules: {} {}",
            stdout.trim(),
            stderr.trim()
        )));
    }
    Ok(())
}
