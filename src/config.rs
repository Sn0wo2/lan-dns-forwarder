use std::{
    collections::HashSet,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    str::FromStr,
};

use anyhow::{Context, ensure};
use hickory_proto::rr::Name;
use ipnet::IpNet;
use rustls_pki_types::ServerName;
use serde::Deserialize;
use tracing::level_filters::LevelFilter;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Config {
    pub log_level: Option<String>,
    pub ca_file: Option<PathBuf>,
    pub primary: Upstream,
    pub backup: Upstream,
    #[serde(default)]
    pub health: Health,
    #[serde(default)]
    pub limits: Limits,
    #[serde(rename = "listener")]
    pub listeners: Vec<Listener>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Upstream {
    pub kind: Kind,
    pub address: SocketAddr,
    pub server_name: String,
    pub path: Option<String>,
    pub route: Option<Route>,
    pub socks5: Option<SocketAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Route {
    Direct,
    Socks5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Kind {
    Doh,
    Dot,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct Health {
    pub qname: String,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub fail_threshold: u32,
    pub success_threshold: u32,
}

impl Default for Health {
    fn default() -> Self {
        Self {
            qname: "www.gstatic.com.".into(),
            interval_ms: 5_000,
            timeout_ms: 3_000,
            fail_threshold: 3,
            success_threshold: 5,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct Limits {
    pub udp_inflight: usize,
    pub udp_payload: u16,
    pub tcp_connections: usize,
    pub tcp_pipeline: usize,
    pub tcp_idle_ms: u64,
    pub connect_timeout_ms: u64,
    pub query_timeout_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            udp_inflight: 256,
            udp_payload: 1232,
            tcp_connections: 64,
            tcp_pipeline: 8,
            tcp_idle_ms: 10_000,
            connect_timeout_ms: 3_000,
            query_timeout_ms: 3_000,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Listener {
    pub name: String,
    pub bind: SocketAddr,
    pub ecs: IpNet,
    pub primary: Option<Upstream>,
    pub backup: Option<Upstream>,
}

impl Upstream {
    fn validate(&self, role: &str) -> anyhow::Result<()> {
        ServerName::try_from(self.server_name.as_str()).with_context(|| {
            format!(
                "{role}.server_name {} is not a valid TLS server name",
                self.server_name
            )
        })?;
        let route = self.route.unwrap_or(match self.kind {
            Kind::Doh => Route::Socks5,
            Kind::Dot => Route::Direct,
        });
        match route {
            Route::Direct => ensure!(self.socks5.is_none(), "{role}: direct route forbids socks5"),
            Route::Socks5 => ensure!(
                self.socks5.is_some(),
                "{role}: socks5 route requires a proxy address"
            ),
        }
        if let Some(path) = &self.path {
            ensure!(self.kind == Kind::Doh, "{role}.path is only valid for DoH");
            ensure!(path.starts_with('/'), "{role}.path must start with '/'");
        }
        Ok(())
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?
            .parse()
            .with_context(|| format!("invalid configuration {}", path.display()))
    }
}

impl FromStr for Config {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> anyhow::Result<Self> {
        let config: Self = toml::from_str(text)?;
        if let Some(level) = &config.log_level {
            level
                .parse::<LevelFilter>()
                .with_context(|| format!("log_level {level} is not a valid level"))?;
        }
        config.primary.validate("primary")?;
        config.backup.validate("backup")?;

        let health = &config.health;
        Name::from_ascii(&health.qname)
            .with_context(|| format!("health.qname {} is not a valid DNS name", health.qname))?;
        ensure!(
            health.interval_ms > 0 && health.timeout_ms > 0,
            "health.interval_ms and health.timeout_ms must be positive"
        );
        ensure!(
            health.fail_threshold > 0 && health.success_threshold > 0,
            "health.fail_threshold and health.success_threshold must be positive"
        );

        let limits = &config.limits;
        ensure!(
            limits.udp_inflight > 0
                && limits.tcp_connections > 0
                && limits.tcp_pipeline > 0
                && limits.tcp_idle_ms > 0
                && limits.connect_timeout_ms > 0
                && limits.query_timeout_ms > 0,
            "limits must be positive"
        );
        ensure!(
            (512..=4096).contains(&limits.udp_payload),
            "limits.udp_payload must be between 512 and 4096"
        );

        ensure!(
            !config.listeners.is_empty(),
            "at least one [[listener]] is required"
        );
        let mut names = HashSet::new();
        let mut binds = HashSet::new();
        for listener in &config.listeners {
            for (role, upstream) in [("primary", &listener.primary), ("backup", &listener.backup)] {
                if let Some(upstream) = upstream {
                    upstream.validate(&format!("listener.{}.{role}", listener.name))?;
                }
            }
            ensure!(
                names.insert(listener.name.as_str()),
                "duplicate listener name {}",
                listener.name
            );
            ensure!(
                listener.bind.port() == 0 || binds.insert(listener.bind),
                "duplicate listener bind address {}",
                listener.bind
            );
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../config.example.toml");

    fn minimal(extra: &str) -> String {
        format!(
            r#"
            [primary]
            kind = "doh"
            address = "8.8.8.8:443"
            server_name = "dns.google"
            socks5 = "127.0.0.1:7891"

            [backup]
            kind = "dot"
            address = "223.5.5.5:853"
            server_name = "dns.alidns.com"

            [[listener]]
            name = "a"
            bind = "127.0.0.1:5353"
            ecs = "183.248.6.0/24"
            {extra}
            "#
        )
    }

    #[test]
    fn the_example_configuration_is_valid() {
        let config: Config = EXAMPLE.parse().unwrap();
        assert_eq!(config.listeners.len(), 2);
        assert_eq!(config.listeners[0].ecs.to_string(), "183.248.6.0/24");
        assert_eq!(config.listeners[1].ecs.to_string(), "123.156.124.0/24");
        assert_eq!(config.primary.kind, Kind::Doh);
        assert_eq!(
            config.primary.socks5,
            Some("127.0.0.1:7891".parse().unwrap())
        );
        assert_eq!(config.backup.kind, Kind::Dot);
        assert_eq!(config.backup.socks5, None);
        assert_eq!(config.backup.address, "223.5.5.5:853".parse().unwrap());
        assert_eq!(config.backup.server_name, "dns.alidns.com");
    }

    #[test]
    fn defaults_apply_to_optional_tables() {
        let config: Config = minimal("").parse().unwrap();
        assert_eq!(config.health.fail_threshold, 3);
        assert_eq!(config.limits.udp_payload, 1232);
        assert_eq!(config.log_level, None);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(minimal("typo = 1").parse::<Config>().is_err());
    }

    #[test]
    fn listeners_are_required_and_unique() {
        let no_listener = minimal("").replace("[[listener]]", "[unused]");
        assert!(no_listener.parse::<Config>().is_err());

        let duplicate_name = format!(
            "{}\n[[listener]]\nname = \"a\"\nbind = \"127.0.0.1:5354\"\necs = \"1.2.3.0/24\"\n",
            minimal("")
        );
        assert!(duplicate_name.parse::<Config>().is_err());

        let duplicate_bind = format!(
            "{}\n[[listener]]\nname = \"b\"\nbind = \"127.0.0.1:5353\"\necs = \"1.2.3.0/24\"\n",
            minimal("")
        );
        assert!(duplicate_bind.parse::<Config>().is_err());
    }

    #[test]
    fn ecs_must_be_a_prefix() {
        let text = minimal("").replace("183.248.6.0/24", "183.248.6.0");
        assert!(text.parse::<Config>().is_err());
    }

    #[test]
    fn thresholds_and_limits_must_be_positive() {
        for table in [
            "[health]\nfail_threshold = 0",
            "[health]\nsuccess_threshold = 0",
            "[health]\ninterval_ms = 0",
            "[limits]\ntcp_connections = 0",
            "[limits]\nudp_payload = 100",
        ] {
            let text = format!("{table}\n{}", minimal(""));
            assert!(text.parse::<Config>().is_err(), "{table}");
        }
    }

    #[test]
    fn upstream_fields_are_validated() {
        let dot_path = minimal("").replace(
            "server_name = \"dns.alidns.com\"",
            "server_name = \"dns.alidns.com\"\npath = \"/dns-query\"",
        );
        assert!(dot_path.parse::<Config>().is_err());

        let bad_path = minimal("").replace(
            "socks5 = \"127.0.0.1:7891\"",
            "socks5 = \"127.0.0.1:7891\"\npath = \"dns-query\"",
        );
        assert!(bad_path.parse::<Config>().is_err());

        let bad_name = minimal("").replace("dns.alidns.com", "not a name");
        assert!(bad_name.parse::<Config>().is_err());
    }

    #[test]
    fn default_routes_require_proxied_doh_and_direct_dot() {
        let no_proxy = minimal("").replace("socks5 = \"127.0.0.1:7891\"", "");
        assert!(no_proxy.parse::<Config>().is_err());

        let proxied_dot = minimal("").replace(
            "server_name = \"dns.alidns.com\"",
            "server_name = \"dns.alidns.com\"\nsocks5 = \"127.0.0.1:7891\"",
        );
        assert!(proxied_dot.parse::<Config>().is_err());
    }

    #[test]
    fn health_qname_and_log_level_are_validated() {
        let bad_qname = format!("[health]\nqname = \"a..b\"\n{}", minimal(""));
        assert!(bad_qname.parse::<Config>().is_err());

        let bad_level = format!("log_level = \"loud\"\n{}", minimal(""));
        assert!(bad_level.parse::<Config>().is_err());

        let good_level = format!("log_level = \"debug\"\n{}", minimal(""));
        assert!(good_level.parse::<Config>().is_ok());
    }
}
