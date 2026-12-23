use anyhow::{Context, bail};
use axum_client_ip::ClientIpSource;
use openidconnect::{
    ClientSecret,
    url::{Host, Url},
};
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
    /// GitHub plugin subscriptions; `None` when `LOC_PLUGINS=off`.
    pub plugins: Option<PluginSettings>,
    /// The public URL passkeys are used at; `None` unless `LOC_PASSKEYS=on`.
    pub passkeys: Option<Url>,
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

/// Settings for the GitHub plugin feature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginSettings {
    /// Seconds between background checks of every watched repository.
    pub check_interval_s: i64,
    /// Optional token that lifts GitHub's anonymous rate limit.
    pub github_token: Option<String>,
    /// Base URL of the GitHub API (only changed in tests).
    pub github_api: String,
}

/// The shortest allowed `LOC_PLUGIN_CHECK_INTERVAL`, in seconds.
const MIN_PLUGIN_INTERVAL_S: i64 = 15 * 60;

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
        let plugins = match m
            .get("LOC_PLUGINS")
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("" | "on") => Some(PluginSettings {
                check_interval_s: match m.get("LOC_PLUGIN_CHECK_INTERVAL") {
                    Some(s) if !s.trim().is_empty() => parse_interval(s)?,
                    _ => 24 * 3600,
                },
                github_token: m
                    .get("LOC_GITHUB_TOKEN")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                github_api: m
                    .get("LOC_GITHUB_API")
                    .map(|s| s.trim().trim_end_matches('/').to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "https://api.github.com".to_string()),
            }),
            Some("off") => None,
            Some(other) => bail!("invalid LOC_PLUGINS {other:?} (expected on|off)"),
        };
        let passkeys = match m
            .get("LOC_PASSKEYS")
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("" | "off") => None,
            Some("on") if !password_login => bail!(
                "LOC_PASSKEYS=on does not work with LOC_PASSWORD_LOGIN=off: passkeys belong to \
                 accounts with a password. Remove one of the two"
            ),
            Some("on") => Some(passkey_url(m)?),
            Some(other) => bail!("invalid LOC_PASSKEYS {other:?} (expected on|off)"),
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
            plugins,
            passkeys,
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

/// `LOC_PUBLIC_URL` as passkeys need it: they are tied to a host name, and
/// browsers offer them only on a secure page. The messages do not repeat the
/// value, which may hold a password.
fn passkey_url(m: &HashMap<String, String>) -> anyhow::Result<Url> {
    const EXAMPLE: &str = "for example https://orca.example.org";
    let raw = m.get("LOC_PUBLIC_URL").map_or("", |s| s.trim());
    if raw.is_empty() {
        bail!(
            "LOC_PASSKEYS=on needs LOC_PUBLIC_URL, the address of this server in the browser, \
             {EXAMPLE}"
        );
    }
    let not_full = || {
        format!(
            "LOC_PUBLIC_URL must be a full address starting with https:// for LOC_PASSKEYS=on, \
             {EXAMPLE}"
        )
    };
    let url = Url::parse(raw).with_context(not_full)?;
    let host = match url.host() {
        Some(Host::Domain(host)) => host,
        Some(_) => bail!(
            "LOC_PUBLIC_URL must have a name for LOC_PASSKEYS=on, {EXAMPLE}: passkeys do not \
             work with an IP address"
        ),
        // `orca.example.org:8443` reads as the scheme "orca.example.org".
        None => bail!(not_full()),
    };
    if url.scheme() != "https" && !(url.scheme() == "http" && host == "localhost") {
        bail!("LOC_PUBLIC_URL must start with https:// for LOC_PASSKEYS=on, {EXAMPLE}");
    }
    let extra = url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some();
    if extra {
        bail!(
            "LOC_PUBLIC_URL must be only https://, the name and the port for LOC_PASSKEYS=on, \
             {EXAMPLE}"
        );
    }
    Ok(url)
}

/// `<n>m`, `<n>h` or `<n>d` as seconds, at least 15 minutes.
fn parse_interval(s: &str) -> anyhow::Result<i64> {
    let t = s.trim();
    let bad =
        || anyhow::anyhow!("invalid LOC_PLUGIN_CHECK_INTERVAL {s:?} (expected e.g. 90m, 24h, 1d)");
    let per = match t.chars().next_back() {
        Some('m') => 60,
        Some('h') => 3600,
        Some('d') => 86_400,
        _ => return Err(bad()),
    };
    let n: i64 = t[..t.len() - 1].parse().map_err(|_| bad())?;
    let secs = n.checked_mul(per).ok_or_else(bad)?;
    if secs < MIN_PLUGIN_INTERVAL_S {
        bail!("LOC_PLUGIN_CHECK_INTERVAL {s:?} is below the 15m minimum");
    }
    Ok(secs)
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
    fn passkeys_off_by_default() {
        assert!(
            Config::from_map(&HashMap::new())
                .unwrap()
                .passkeys
                .is_none()
        );
        for v in ["", "  ", "off", " OFF "] {
            let c = Config::from_map(&m(&[("LOC_PASSKEYS", v)])).unwrap();
            assert!(c.passkeys.is_none(), "{v:?}");
        }
        assert!(Config::from_map(&m(&[("LOC_PASSKEYS", "maybe")])).is_err());
    }
    #[test]
    fn public_url_alone_does_not_turn_passkeys_on() {
        for url in ["https://orca.example.org", "https://192.0.2.7", "not a url"] {
            let c = Config::from_map(&m(&[("LOC_PUBLIC_URL", url)])).unwrap();
            assert!(c.passkeys.is_none(), "{url}");
        }
        let c = Config::from_map(&m(&[
            ("LOC_OIDC_ISSUER", "https://idp.example.org"),
            ("LOC_OIDC_CLIENT_ID", "orca"),
            ("LOC_OIDC_CLIENT_SECRET", "s3cret"),
            ("LOC_PUBLIC_URL", "https://orca.example.org"),
        ]))
        .unwrap();
        assert!(c.oidc.is_some() && c.passkeys.is_none());
    }
    #[test]
    fn passkeys_need_a_usable_public_url() {
        let get =
            |url: &str| Config::from_map(&m(&[("LOC_PASSKEYS", " On "), ("LOC_PUBLIC_URL", url)]));
        for (url, origin) in [
            ("https://orca.example.org", "https://orca.example.org"),
            (
                " https://orca.example.org:8443/ ",
                "https://orca.example.org:8443",
            ),
            ("http://localhost:8443", "http://localhost:8443"),
        ] {
            let got = get(url).unwrap().passkeys.unwrap();
            assert_eq!(got.origin().ascii_serialization(), origin);
        }
        for url in [
            "",
            "  ",
            "orca.example.org",
            "orca.example.org:8443",
            "localhost:8443",
            "not a url",
            "https://192.0.2.7",
            "https://192.0.2.7:8443",
            "https://[2001:db8::7]",
            "http://127.0.0.1:8443",
            "http://orca.example.org",
            "http://orca.localhost",
            "ftp://orca.example.org",
            "https://orca.example.org/orca",
            "https://orca.example.org/?a=b",
            "https://orca.example.org/#a",
            "https://duck@orca.example.org",
            "https://duck:quack@orca.example.org",
        ] {
            let e = get(url).expect_err(url).to_string();
            assert!(e.contains("LOC_PUBLIC_URL"), "{url:?}: {e}");
            assert!(!e.contains("quack"), "{e}");
        }
        for (url, says) in [
            ("orca.example.org", "a full address starting with https://"),
            (
                "orca.example.org:8443",
                "a full address starting with https://",
            ),
            ("localhost:8443", "a full address starting with https://"),
            ("https://192.0.2.7:8443", "an IP address"),
            ("https://[2001:db8::7]", "an IP address"),
        ] {
            let e = get(url).unwrap_err().to_string();
            assert!(e.contains(says), "{url:?}: {e}");
            assert_eq!(e.contains("IP address"), says == "an IP address", "{e}");
        }
        assert!(Config::from_map(&m(&[("LOC_PASSKEYS", "on")])).is_err());
    }
    #[test]
    fn passkeys_refused_without_password_login() {
        let mut v = vec![
            ("LOC_PASSKEYS", "on"),
            ("LOC_OIDC_ISSUER", "https://idp.example.org"),
            ("LOC_OIDC_CLIENT_ID", "orca"),
            ("LOC_OIDC_CLIENT_SECRET", "s3cret"),
            ("LOC_PUBLIC_URL", "https://orca.example.org"),
        ];
        assert!(Config::from_map(&m(&v)).unwrap().passkeys.is_some());
        v.push(("LOC_PASSWORD_LOGIN", "off"));
        let e = Config::from_map(&m(&v)).unwrap_err().to_string();
        assert!(
            e.contains("LOC_PASSKEYS") && e.contains("LOC_PASSWORD_LOGIN"),
            "{e}"
        );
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

    #[test]
    fn plugins_default_on() {
        let c = Config::from_map(&HashMap::new()).unwrap();
        assert_eq!(
            c.plugins,
            Some(PluginSettings {
                check_interval_s: 86_400,
                github_token: None,
                github_api: "https://api.github.com".into(),
            })
        );
    }
    #[test]
    fn plugins_off() {
        assert_eq!(
            Config::from_map(&m(&[("LOC_PLUGINS", "off")]))
                .unwrap()
                .plugins,
            None
        );
        assert!(Config::from_map(&m(&[("LOC_PLUGINS", "maybe")])).is_err());
        for blank in ["", "  "] {
            let c = Config::from_map(&m(&[("LOC_PLUGINS", blank)])).unwrap();
            assert!(c.plugins.is_some(), "{blank:?}");
        }
    }
    #[test]
    fn plugin_interval_parse() {
        let get = |v: &str| Config::from_map(&m(&[("LOC_PLUGIN_CHECK_INTERVAL", v)]));
        let secs = |v: &str| get(v).unwrap().plugins.unwrap().check_interval_s;
        assert_eq!(secs("90m"), 5400);
        assert_eq!(secs("2h"), 7200);
        assert_eq!(secs("1d"), 86_400);
        assert_eq!(secs(" 15m "), 900);
        for blank in ["", "  "] {
            assert_eq!(secs(blank), 86_400, "{blank:?}");
        }
        for bad in ["10m", "abc", "h", "5", "-1h", "1.5h", "24ч", "é", "1日"] {
            assert!(get(bad).is_err(), "{bad:?}");
        }
    }
    #[test]
    fn github_token_blank_is_none() {
        let get = |v: &str| {
            Config::from_map(&m(&[("LOC_GITHUB_TOKEN", v)]))
                .unwrap()
                .plugins
                .unwrap()
                .github_token
        };
        assert_eq!(get("  "), None);
        assert_eq!(get(" ghp_x "), Some("ghp_x".to_string()));
    }
}
