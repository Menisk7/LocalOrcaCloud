use anyhow::{Context, bail};
use axum_client_ip::ClientIpSource;
use openidconnect::ClientSecret;
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsMode {
    Internal,
    Off,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    pub tls: TlsMode,
    pub port: u16,
    pub ca_port: u16,
    pub hostnames: Vec<String>,
    /// `LOC_HOSTNAMES` was not set, so `hostnames` are this machine's own
    /// name and `localhost`. In a container that name changes on re-creation.
    pub hostnames_defaulted: bool,
    pub registration_open: bool,
    /// Where the client address for the sign-in limits comes from.
    pub client_ip_source: ClientIpSource,
    /// Whether accounts can sign in with their password. Only off when `oidc` is set.
    pub password_login: bool,
    pub oidc: Option<OidcConfig>,
}

/// Sign-in through an OpenID Connect provider, next to password sign-in.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: ClientSecret,
    /// The URL OrcaSlicer reaches this server at, without a trailing slash.
    pub public_url: String,
    /// Shown on the sign-in button.
    pub name: String,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Config> {
        let map: HashMap<String, String> = std::env::vars().collect();
        Self::from_map(&map)
    }

    pub fn from_map(m: &HashMap<String, String>) -> anyhow::Result<Config> {
        let tls = match m
            .get("LOC_TLS")
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("internal") => TlsMode::Internal,
            Some("off") => TlsMode::Off,
            Some(other) => bail!("invalid LOC_TLS {other:?} (expected internal|off)"),
        };
        let registration_open = match m
            .get("LOC_REGISTRATION")
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("open") => true,
            Some("closed") => false,
            Some(other) => bail!("invalid LOC_REGISTRATION {other:?} (expected open|closed)"),
        };
        let default_port = if tls == TlsMode::Off { 8080 } else { 8443 };
        let port = parse_port(m, "LOC_PORT", default_port)?;
        let ca_port = parse_port(m, "LOC_CA_PORT", 8080)?;
        let mut hostnames: Vec<String> = m
            .get("LOC_HOSTNAMES")
            .map(|s| {
                s.split(',')
                    .map(|h| h.trim().to_string())
                    .filter(|h| !h.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let hostnames_defaulted = hostnames.is_empty();
        if hostnames_defaulted {
            hostnames = vec![
                gethostname::gethostname().to_string_lossy().into_owned(),
                "localhost".to_string(),
            ];
        }
        let data_dir = m
            .get("LOC_DATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/data"));
        let client_ip_source = match m.get("LOC_CLIENT_IP_SOURCE").map(|s| s.trim()) {
            Some(s) if !s.is_empty() => s.parse().context("invalid LOC_CLIENT_IP_SOURCE")?,
            _ => ClientIpSource::ConnectInfo,
        };
        let oidc = oidc_from_map(m)?;
        let password_login = match m
            .get("LOC_PASSWORD_LOGIN")
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("on") => true,
            Some("off") if oidc.is_some() => false,
            Some("off") => {
                bail!("LOC_PASSWORD_LOGIN=off needs LOC_OIDC_ISSUER, or nobody could sign in")
            }
            Some(other) => bail!("invalid LOC_PASSWORD_LOGIN {other:?} (expected on|off)"),
        };
        Ok(Config {
            data_dir,
            tls,
            port,
            ca_port,
            hostnames,
            hostnames_defaulted,
            registration_open,
            client_ip_source,
            password_login,
            oidc,
        })
    }
}

fn oidc_from_map(m: &HashMap<String, String>) -> anyhow::Result<Option<OidcConfig>> {
    let Some(issuer) = m
        .get("LOC_OIDC_ISSUER")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let get = |key: &str| {
        m.get(key)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let need =
        |key: &str| get(key).with_context(|| format!("{key} is required with LOC_OIDC_ISSUER"));
    let client_secret = match (
        get("LOC_OIDC_CLIENT_SECRET"),
        get("LOC_OIDC_CLIENT_SECRET_FILE"),
    ) {
        (Some(s), None) => s,
        (None, Some(path)) => std::fs::read_to_string(&path)
            .with_context(|| format!("reading LOC_OIDC_CLIENT_SECRET_FILE {path}"))?
            .trim()
            .to_string(),
        _ => bail!("set one of LOC_OIDC_CLIENT_SECRET or LOC_OIDC_CLIENT_SECRET_FILE"),
    };
    Ok(Some(OidcConfig {
        issuer: issuer.to_string(),
        client_id: need("LOC_OIDC_CLIENT_ID")?,
        client_secret: ClientSecret::new(client_secret),
        public_url: need("LOC_PUBLIC_URL")?.trim_end_matches('/').to_string(),
        name: get("LOC_OIDC_NAME").unwrap_or_else(|| "single sign-on".to_string()),
    }))
}

fn parse_port(m: &HashMap<String, String>, key: &str, default: u16) -> anyhow::Result<u16> {
    match m.get(key) {
        None => Ok(default),
        Some(s) => s
            .trim()
            .parse()
            .with_context(|| format!("invalid {key} {s:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::path::PathBuf;

    fn m(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn defaults_tls_internal() {
        let c = Config::from_map(&HashMap::new()).unwrap();
        assert_eq!(
            (c.tls, c.port, c.ca_port, c.registration_open),
            (TlsMode::Internal, 8443, 8080, true)
        );
        assert_eq!(c.data_dir, PathBuf::from("/data"));
        assert_eq!(c.hostnames.last().unwrap(), "localhost");
        assert!(c.hostnames_defaulted);
    }
    #[test]
    fn loc_data_sets_data_dir() {
        let c = Config::from_map(&m(&[("LOC_DATA", "/var/loc")])).unwrap();
        assert_eq!(c.data_dir, PathBuf::from("/var/loc"));
    }
    #[test]
    fn tls_off_defaults_port_8080() {
        let c = Config::from_map(&m(&[("LOC_TLS", "off")])).unwrap();
        assert_eq!((c.tls, c.port), (TlsMode::Off, 8080));
    }
    #[test]
    fn hostnames_split_and_trimmed() {
        let c = Config::from_map(&m(&[("LOC_HOSTNAMES", "orca.lan, 192.168.1.20")])).unwrap();
        assert_eq!(c.hostnames, vec!["orca.lan", "192.168.1.20"]);
        assert!(!c.hostnames_defaulted);
    }
    #[test]
    fn blank_hostnames_fall_back_to_defaults() {
        for v in ["", ",", " , "] {
            let c = Config::from_map(&m(&[("LOC_HOSTNAMES", v)])).unwrap();
            assert_eq!(c.hostnames.len(), 2, "{v:?}");
            assert_eq!(c.hostnames[1], "localhost");
        }
    }
    #[test]
    fn oidc_off_unless_configured() {
        let c = Config::from_map(&HashMap::new()).unwrap();
        assert!(c.oidc.is_none() && c.password_login);
    }
    #[test]
    fn oidc_settings() {
        let full = [
            ("LOC_OIDC_ISSUER", "https://idp.example/x"),
            ("LOC_OIDC_CLIENT_ID", "orca"),
            ("LOC_OIDC_CLIENT_SECRET", "s3cret"),
            ("LOC_PUBLIC_URL", "https://orca.example/"),
        ];
        let c = Config::from_map(&m(&full)).unwrap();
        let o = c.oidc.unwrap();
        assert_eq!(o.public_url, "https://orca.example");
        assert!(c.password_login && c.registration_open);
        assert!(!format!("{:?}", o.client_secret).contains("s3cret"));
        assert!(Config::from_map(&m(&full[..3])).is_err());
        let mut off = full.to_vec();
        off.push(("LOC_PASSWORD_LOGIN", "off"));
        assert!(!Config::from_map(&m(&off)).unwrap().password_login);
        assert!(Config::from_map(&m(&[("LOC_PASSWORD_LOGIN", "off")])).is_err());
    }
    #[test]
    fn bad_values_rejected() {
        for (k, v) in [
            ("LOC_TLS", "maybe"),
            ("LOC_REGISTRATION", "x"),
            ("LOC_PORT", "abc"),
            ("LOC_CLIENT_IP_SOURCE", "Forwarded-For"),
            ("LOC_PASSWORD_LOGIN", "maybe"),
        ] {
            assert!(Config::from_map(&m(&[(k, v)])).is_err(), "{k}={v}");
        }
    }

    #[test]
    fn client_ip_source_values() {
        use axum_client_ip::ClientIpSource as S;
        let get = |v: &[(&str, &str)]| Config::from_map(&m(v)).unwrap().client_ip_source;
        assert_eq!(get(&[]), S::ConnectInfo);
        assert_eq!(get(&[("LOC_CLIENT_IP_SOURCE", "")]), S::ConnectInfo);
        assert_eq!(get(&[("LOC_CLIENT_IP_SOURCE", "  ")]), S::ConnectInfo);
        assert_eq!(
            get(&[("LOC_CLIENT_IP_SOURCE", "RightmostXForwardedFor")]),
            S::RightmostXForwardedFor
        );
        assert_eq!(get(&[("LOC_CLIENT_IP_SOURCE", " XRealIp ")]), S::XRealIp);
    }
}
