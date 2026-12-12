//! Per-instance local CA and server certificate.
//!
//! The CA is created once and never regenerated (PCs install it once); the
//! server certificate is re-issued from it when the SAN list changes or it is
//! close to expiry.
//!
//! PCs install the CA as a trusted root, so a copy of `ca.key` would otherwise
//! let its holder impersonate any site to them. The CA is therefore limited to
//! TLS server certificates for private-network names and addresses, plus the
//! names it was created for.

use anyhow::{Context, anyhow, bail};
use axum_server::tls_rustls::RustlsConfig;
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use time::{Duration, OffsetDateTime};

const CA_DAYS: i64 = 3650;
/// Kept under Apple's 398-day limit for TLS server certificates (the 1 h
/// backdate included); renewed automatically, see `renew`.
const SERVER_DAYS: i64 = 397;
const RENEW_BEFORE_SECS: i64 = 30 * 86400;
/// Subject CN of the server certificate. With no DNS SAN (an IP-only
/// `LOC_HOSTNAMES`) clients check the CN against the CA's DNS name
/// constraints: Windows always, OpenSSL when it looks like a host name. So
/// `CN=192.168.1.50` is refused by OpenSSL and a free-text CN by Windows; this
/// one is a DNS name under `internal`, which every CA made here permits.
const SERVER_CN: &str = "localorcacloud.internal";
/// Name suffixes that only resolve inside a private network.
const PRIVATE_DNS: [&str; 8] = [
    "localhost",
    "local",
    "lan",
    "home",
    "home.arpa",
    "internal",
    "intranet",
    "localdomain",
];

/// Loopback, private, link-local and carrier-grade NAT (VPN overlay) ranges.
fn private_nets() -> [(IpAddr, u8); 9] {
    let v4 = |a, b, prefix| (IpAddr::V4(Ipv4Addr::new(a, b, 0, 0)), prefix);
    let v6 = |first, prefix| {
        (
            IpAddr::V6(Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, 0)),
            prefix,
        )
    };
    [
        v4(127, 0, 8),
        v4(10, 0, 8),
        v4(172, 16, 12),
        v4(192, 168, 16),
        v4(169, 254, 16),
        v4(100, 64, 10),
        (IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
        v6(0xfc00, 7),
        v6(0xfe80, 10),
    ]
}

/// What the CA may sign: private-network names and addresses, and `sans`.
fn name_constraints(sans: &[String]) -> NameConstraints {
    let mut permitted: Vec<GeneralSubtree> = PRIVATE_DNS
        .iter()
        .map(|d| GeneralSubtree::DnsName(d.to_string()))
        .collect();
    permitted.extend(private_nets().into_iter().map(|(addr, prefix)| {
        GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(addr, prefix))
    }));
    permitted.extend(sans.iter().map(|san| match san.parse::<IpAddr>() {
        Ok(ip) => {
            let host = if ip.is_ipv4() { 32 } else { 128 };
            GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(ip, host))
        }
        Err(_) => GeneralSubtree::DnsName(san.clone()),
    }));
    NameConstraints {
        permitted_subtrees: permitted,
        excluded_subtrees: Vec::new(),
    }
}

#[derive(Debug, Clone)]
pub struct CertPaths {
    pub ca_cert: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
}

fn write_file(path: &Path, bytes: &[u8], mode: u32) -> anyhow::Result<()> {
    // Write to a private temp file, then rename, so a crash never leaves a
    // half-written certificate or key.
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn pem_to_der(pem: &str) -> anyhow::Result<Vec<u8>> {
    rustls_pemfile::certs(&mut pem.as_bytes())
        .next()
        .ok_or_else(|| anyhow!("no certificate in PEM"))?
        .map(|c| c.to_vec())
        .map_err(Into::into)
}

fn load_ca(dir: &Path) -> anyhow::Result<(String, KeyPair)> {
    let (crt, key) = (dir.join("ca.crt"), dir.join("ca.key"));
    let hint = format!(
        "refusing to replace the CA ({} / {}); fix or restore both files, or delete both to force a new CA (every PC must then re-install it)",
        crt.display(),
        key.display()
    );
    let cert = std::fs::read_to_string(&crt).with_context(|| hint.clone())?;
    let key_pem = std::fs::read_to_string(&key).with_context(|| hint.clone())?;
    let key = KeyPair::from_pem(&key_pem).map_err(|e| anyhow!("{hint}: bad ca.key: {e}"))?;
    pem_to_der(&cert).map_err(|e| anyhow!("{hint}: bad ca.crt: {e}"))?;
    Ok((cert, key))
}

fn create_ca(dir: &Path, sans: &[String]) -> anyhow::Result<(String, KeyPair)> {
    let key = KeyPair::generate()?;
    let suffix = hex::encode(rand_bytes::<4>());
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        format!("LocalOrcaCloud Local CA ({suffix})"),
    );
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    // Limits on what this CA (or a stolen copy of its key) can vouch for:
    // only TLS servers, and only the names in `name_constraints`.
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.name_constraints = Some(name_constraints(sans));
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::hours(1);
    params.not_after = now + Duration::days(CA_DAYS);
    let cert = params.self_signed(&key)?;
    let pem = cert.pem();
    write_file(&dir.join("ca.key"), key.serialize_pem().as_bytes(), 0o600)?;
    write_file(&dir.join("ca.crt"), pem.as_bytes(), 0o644)?;
    Ok((pem, key))
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    use rand::RngCore;
    let mut b = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

fn server_cert_current(dir: &Path, sans: &[String]) -> bool {
    let read = |n: &str| std::fs::read_to_string(dir.join(n)).ok();
    let (Some(crt), Some(listed), true) = (
        read("server.crt"),
        read("server.sans"),
        dir.join("server.key").exists(),
    ) else {
        return false;
    };
    if listed
        .lines()
        .map(str::trim)
        .ne(sans.iter().map(String::as_str))
    {
        return false;
    }
    let Ok(der) = pem_to_der(&crt) else {
        return false;
    };
    let Ok((_, x)) = x509_parser::parse_x509_certificate(&der) else {
        return false;
    };
    // Certificates issued before the AKID fix are re-issued (same CA).
    let has_akid = x.extensions().iter().any(|e| {
        matches!(
            e.parsed_extension(),
            x509_parser::extensions::ParsedExtension::AuthorityKeyIdentifier(_)
        )
    });
    has_akid
        && !needs_renewal(
            x.validity().not_after.timestamp(),
            OffsetDateTime::now_utc().unix_timestamp(),
        )
}

/// True when a certificate expiring at `not_after` (Unix s) is due for
/// re-issue at `now` (30 days or less left).
fn needs_renewal(not_after: i64, now: i64) -> bool {
    not_after - now <= RENEW_BEFORE_SECS
}

/// A server certificate for `sans`, signed by the CA, with its key.
fn sign_server(
    sans: &[String],
    issuer: &Issuer<'_, KeyPair>,
) -> anyhow::Result<(rcgen::Certificate, KeyPair)> {
    let key = KeyPair::generate()?;
    // `new` turns IP literals into IP SANs and everything else into DNS SANs.
    let mut params =
        CertificateParams::new(sans.to_vec()).context("invalid hostname for certificate")?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, SERVER_CN);
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    // OpenSSL in strict mode (OrcaSlicer's libcurl) rejects a leaf without an
    // Authority Key Identifier ("Missing Authority Key Identifier").
    params.use_authority_key_identifier_extension = true;
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::hours(1);
    params.not_after = now + Duration::days(SERVER_DAYS);
    let cert = params.signed_by(&key, issuer)?;
    Ok((cert, key))
}

fn issue_server(dir: &Path, sans: &[String], issuer: &Issuer<'_, KeyPair>) -> anyhow::Result<()> {
    let (cert, key) = sign_server(sans, issuer)?;
    // Key first: a crash between writes then just triggers a re-issue.
    write_file(
        &dir.join("server.key"),
        key.serialize_pem().as_bytes(),
        0o600,
    )?;
    write_file(&dir.join("server.crt"), cert.pem().as_bytes(), 0o644)?;
    write_file(
        &dir.join("server.sans"),
        format!("{}\n", sans.join("\n")).as_bytes(),
        0o644,
    )?;
    Ok(())
}

/// Why a client that trusts the CA would refuse its certificate for `name`,
/// or `None` when it would accept it. Asked of a real verifier with a
/// throwaway certificate, so the answer follows the CA's name constraints
/// exactly. A name the verifier cannot be asked about is left to the clients.
fn refusal(issuer: &Issuer<'_, KeyPair>, ca_pem: &str, name: &str) -> Option<String> {
    let server_name = ServerName::try_from(name.to_string()).ok()?;
    let (cert, _) = sign_server(&[name.to_string()], issuer).ok()?;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(pem_to_der(ca_pem).ok()?))
        .ok()?;
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(ring_provider()))
            .build()
            .ok()?;
    verifier
        .verify_server_cert(cert.der(), &[], &server_name, &[], UnixTime::now())
        .err()
        .map(|e| e.to_string())
}

/// Whether the CA carries name constraints (CAs made by older versions do not).
pub fn ca_is_constrained(ca_pem: &str) -> bool {
    let Ok(der) = pem_to_der(ca_pem) else {
        return false;
    };
    x509_parser::parse_x509_certificate(&der)
        .is_ok_and(|(_, x)| x.name_constraints().ok().flatten().is_some())
}

/// The `hostnames` the CA in `dir` may sign; all of them when there is no CA
/// yet (it will be created for them) or it cannot be loaded (`ensure_certs`
/// reports that).
pub fn signable(dir: &Path, hostnames: &[String]) -> Vec<String> {
    let Ok((ca_pem, ca_key)) = load_ca(dir) else {
        return hostnames.to_vec();
    };
    let Ok(issuer) = Issuer::from_ca_cert_pem(&ca_pem, ca_key) else {
        return hostnames.to_vec();
    };
    hostnames
        .iter()
        .filter(|h| !ca_is_constrained(&ca_pem) || refusal(&issuer, &ca_pem, h).is_none())
        .cloned()
        .collect()
}

/// Creates (once) the CA and (re)issues the server certificate as needed.
pub fn ensure_certs(dir: &Path, hostnames: &[String]) -> anyhow::Result<CertPaths> {
    let sans: Vec<String> = hostnames
        .iter()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .collect();
    if sans.is_empty() {
        bail!("at least one hostname is required for the server certificate");
    }
    // A malformed name must fail before a CA is created around it.
    CertificateParams::new(sans.clone()).context("invalid hostname for certificate")?;
    std::fs::create_dir_all(dir)?;
    // A new CA only when there is no usable trust anchor to lose: neither
    // file exists, or only ca.key (create_ca writes the key first, so that is
    // a crash mid-creation). Anything else must not silently re-key.
    let crt_exists = dir.join("ca.crt").exists();
    let (ca_pem, ca_key, ca_new) = if !crt_exists {
        let (p, k) = create_ca(dir, &sans)?;
        (p, k, true)
    } else {
        let (p, k) = load_ca(dir)?;
        (p, k, false)
    };
    let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key).context("loading CA for signing")?;
    if !ca_new && ca_is_constrained(&ca_pem) {
        let refused: Vec<String> = sans
            .iter()
            .filter_map(|san| refusal(&issuer, &ca_pem, san).map(|why| format!("{san} ({why})")))
            .collect();
        if !refused.is_empty() {
            bail!(
                "this server's CA may not sign a certificate for: {}. It signs private-network \
                 names and addresses (such as nas.lan, nas.local or 192.168.x.x) and the names \
                 it was created for. Use a name it covers, or delete both {} and {} to make a \
                 new CA that includes it (every PC must then install the new CA)",
                refused.join("; "),
                dir.join("ca.crt").display(),
                dir.join("ca.key").display()
            );
        }
    }
    if ca_new || !server_cert_current(dir, &sans) {
        issue_server(dir, &sans, &issuer)?;
    }
    Ok(CertPaths {
        ca_cert: dir.join("ca.crt"),
        server_cert: dir.join("server.crt"),
        server_key: dir.join("server.key"),
    })
}

/// SHA-256 of the certificate DER, uppercase hex, colon-separated.
pub fn fingerprint_sha256(cert_pem: &str) -> String {
    let der = pem_to_der(cert_pem).unwrap_or_default();
    Sha256::digest(&der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// The `ring` provider. Deprecated upstream only for lacking post-quantum
/// suites; chosen deliberately so the static musl build needs no aws-lc.
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Installs `ring` as the process-wide rustls provider (idempotent).
pub fn install_crypto_provider() {
    let _ = ring_provider().install_default();
}

/// rustls server config with TLS 1.2 and 1.3 (Orca on Windows caps at 1.2).
pub fn rustls_config(paths: &CertPaths) -> anyhow::Result<RustlsConfig> {
    Ok(RustlsConfig::from_config(server_config(paths)?))
}

/// Re-runs `ensure_certs` and, if that re-issued the server certificate,
/// swaps it into the running listener. Returns whether it reloaded.
pub fn renew(dir: &Path, hostnames: &[String], cfg: &RustlsConfig) -> anyhow::Result<bool> {
    let before = std::fs::read(dir.join("server.crt")).ok();
    let paths = ensure_certs(dir, hostnames)?;
    if std::fs::read(&paths.server_cert).ok() == before {
        return Ok(false);
    }
    cfg.reload_from_config(server_config(&paths)?);
    Ok(true)
}

tokio::task_local! {
    static CLIENT_NAME: Arc<OnceLock<String>>;
}

/// Runs the TLS handshake `f`; `name` then holds the host name the client
/// asked for, if it sent one. A failed handshake does not say it otherwise.
pub async fn noting_client_name<F: Future>(name: Arc<OnceLock<String>>, f: F) -> F::Output {
    CLIENT_NAME.scope(name, f).await
}

/// The one server certificate, whatever name the client asks for.
#[derive(Debug)]
struct OneCert(Arc<CertifiedKey>);

impl ResolvesServerCert for OneCert {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(name) = hello.server_name() {
            let _ = CLIENT_NAME.try_with(|n| n.set(name.to_string()));
        }
        Some(self.0.clone())
    }
}

/// The certificates in use, as debug mode shows them.
#[derive(Debug, Clone)]
pub struct CertInfo {
    pub ca_name: String,
    pub ca_fingerprint: String,
    pub ca_until: String,
    pub server_until: String,
}

/// Reads the certificates in `dir`; `None` when either cannot be read.
pub fn cert_info(dir: &Path) -> Option<CertInfo> {
    let read = |file: &str| {
        let pem = std::fs::read_to_string(dir.join(file)).ok()?;
        let der = pem_to_der(&pem).ok()?;
        let (_, x) = x509_parser::parse_x509_certificate(&der).ok()?;
        let name = x
            .subject()
            .iter_common_name()
            .next()
            .and_then(|n| n.as_str().ok())
            .unwrap_or("?")
            .to_string();
        let until = x.validity().not_after.to_datetime().date().to_string();
        Some((pem, name, until))
    };
    let (ca_pem, ca_name, ca_until) = read("ca.crt")?;
    let (_, _, server_until) = read("server.crt")?;
    Some(CertInfo {
        ca_name,
        ca_fingerprint: fingerprint_sha256(&ca_pem),
        ca_until,
        server_until,
    })
}

fn server_config(paths: &CertPaths) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let certs = rustls_pemfile::certs(&mut std::fs::read(&paths.server_cert)?.as_slice())
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut std::fs::read(&paths.server_key)?.as_slice())?
        .ok_or_else(|| anyhow!("no private key in {}", paths.server_key.display()))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(OneCert(Arc::new(CertifiedKey::from_der(
            certs,
            key,
            &ring_provider(),
        )?))));
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::RootCertStore;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    fn der(path: &Path) -> CertificateDer<'static> {
        let pem = fs::read(path).unwrap();
        rustls_pemfile::certs(&mut pem.as_slice())
            .next()
            .unwrap()
            .unwrap()
    }

    #[test]
    fn server_cert_akid_matches_ca_skid() {
        use x509_parser::extensions::ParsedExtension;
        let t = tempfile::tempdir().unwrap();
        let a = ensure_certs(t.path(), &["orca.lan".into()]).unwrap();
        let ca = der(&a.ca_cert);
        let srv = der(&a.server_cert);
        let (_, ca) = x509_parser::parse_x509_certificate(&ca).unwrap();
        let (_, srv) = x509_parser::parse_x509_certificate(&srv).unwrap();
        let skid = ca
            .extensions()
            .iter()
            .find_map(|e| match e.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0.to_vec()),
                _ => None,
            })
            .expect("CA has SKID");
        let akid = srv
            .extensions()
            .iter()
            .find_map(|e| match e.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(a) => {
                    a.key_identifier.as_ref().map(|k| k.0.to_vec())
                }
                _ => None,
            })
            .expect("server cert has AKID");
        assert_eq!(akid, skid);
    }

    #[test]
    fn ensure_certs_is_stable_across_runs() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let a = ensure_certs(d, &["orca.lan".into()]).unwrap();
        let ca1 = fs::read(&a.ca_cert).unwrap();
        let srv1 = fs::read(&a.server_cert).unwrap();
        ensure_certs(d, &["orca.lan".into()]).unwrap();
        assert_eq!(fs::read(&a.ca_cert).unwrap(), ca1);
        assert_eq!(fs::read(&a.server_cert).unwrap(), srv1);
        assert_eq!(
            fs::read_to_string(d.join("server.sans")).unwrap().trim(),
            "orca.lan"
        );
    }

    #[test]
    fn san_change_reissues_server_cert_same_ca() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let a = ensure_certs(d, &["orca.lan".into()]).unwrap();
        let (ca1, srv1) = (
            fs::read(&a.ca_cert).unwrap(),
            fs::read(&a.server_cert).unwrap(),
        );
        ensure_certs(d, &["orca.lan".into(), "192.168.1.20".into()]).unwrap();
        assert_eq!(fs::read(&a.ca_cert).unwrap(), ca1);
        let srv2 = fs::read(&a.server_cert).unwrap();
        assert_ne!(srv2, srv1);
        let c = der(&a.server_cert);
        let (_, x) = x509_parser::parse_x509_certificate(&c).unwrap();
        let san = x.subject_alternative_name().unwrap().unwrap();
        assert!(san.value.general_names.iter().any(|g| matches!(
            g,
            x509_parser::extensions::GeneralName::IPAddress(b) if *b == [192, 168, 1, 20]
        )));
        assert!(
            san.value
                .general_names
                .iter()
                .any(|g| matches!(g, x509_parser::extensions::GeneralName::DNSName("orca.lan")))
        );
        // still chains to the unchanged CA
        verify(&a, "orca.lan");
    }

    fn verify(a: &CertPaths, name: &'static str) {
        install_crypto_provider();
        let mut roots = RootCertStore::empty();
        roots.add(der(&a.ca_cert)).unwrap();
        let v = WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .unwrap();
        v.verify_server_cert(
            &der(&a.server_cert),
            &[],
            &ServerName::try_from(name).unwrap(),
            &[],
            UnixTime::now(),
        )
        .unwrap();
    }

    #[test]
    fn server_cert_chains_to_ca() {
        let t = tempfile::tempdir().unwrap();
        let a = ensure_certs(t.path(), &["orca.lan".into(), "localhost".into()]).unwrap();
        verify(&a, "orca.lan");
        verify(&a, "localhost");
    }

    #[test]
    fn ca_is_constrained_and_named() {
        let t = tempfile::tempdir().unwrap();
        let a = ensure_certs(t.path(), &["orca.lan".into()]).unwrap();
        let c = der(&a.ca_cert);
        let (_, x) = x509_parser::parse_x509_certificate(&c).unwrap();
        let bc = x.basic_constraints().unwrap().unwrap().value;
        assert!(bc.ca);
        assert_eq!(bc.path_len_constraint, Some(0));
        let cn = x
            .subject()
            .iter_common_name()
            .next()
            .unwrap()
            .as_str()
            .unwrap();
        assert!(cn.starts_with("LocalOrcaCloud Local CA ("), "{cn}");
        let days =
            (x.validity().not_after.timestamp() - x.validity().not_before.timestamp()) / 86400;
        assert!(days >= 3650, "{days}");
    }

    #[test]
    fn corrupt_ca_key_is_an_error_and_ca_untouched() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let a = ensure_certs(d, &["orca.lan".into()]).unwrap();
        let ca1 = fs::read(&a.ca_cert).unwrap();
        fs::write(d.join("ca.key"), "garbage").unwrap();
        let e = ensure_certs(d, &["orca.lan".into()]).unwrap_err();
        let msg = format!("{e:#}");
        assert!(msg.contains("ca.crt") && msg.contains("ca.key"), "{msg}");
        assert_eq!(fs::read(&a.ca_cert).unwrap(), ca1);
        assert_eq!(fs::read_to_string(d.join("ca.key")).unwrap(), "garbage");
        // ca.key missing while ca.crt exists is also refused
        fs::remove_file(d.join("ca.key")).unwrap();
        assert!(ensure_certs(d, &["orca.lan".into()]).is_err());
        assert_eq!(fs::read(&a.ca_cert).unwrap(), ca1);
    }

    #[test]
    fn missing_ca_crt_with_key_regenerates() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let a = ensure_certs(d, &["orca.lan".into()]).unwrap();
        fs::remove_file(&a.ca_cert).unwrap();
        ensure_certs(d, &["orca.lan".into()]).unwrap();
        verify(&a, "orca.lan");
    }

    /// What someone holding a copy of `ca.key` can do: sign a server
    /// certificate for any name they like.
    fn rogue_cert(dir: &Path, name: &str) -> CertificateDer<'static> {
        let ca_pem = fs::read_to_string(dir.join("ca.crt")).unwrap();
        let ca_key = KeyPair::from_pem(&fs::read_to_string(dir.join("ca.key")).unwrap()).unwrap();
        let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key).unwrap();
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let cert = params
            .signed_by(&KeyPair::generate().unwrap(), &issuer)
            .unwrap();
        cert.der().clone()
    }

    /// Whether a client that trusts the CA in `dir` accepts `cert` for `name`.
    fn client_accepts(dir: &Path, cert: &CertificateDer<'static>, name: &str) -> bool {
        install_crypto_provider();
        let mut roots = RootCertStore::empty();
        roots.add(der(&dir.join("ca.crt"))).unwrap();
        let v = WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .unwrap();
        v.verify_server_cert(
            cert,
            &[],
            &ServerName::try_from(name.to_string()).unwrap(),
            &[],
            UnixTime::now(),
        )
        .is_ok()
    }

    #[test]
    fn stolen_ca_key_cannot_sign_public_names() {
        let t = tempfile::tempdir().unwrap();
        ensure_certs(t.path(), &["orca.lan".into()]).unwrap();
        for name in [
            "example.com",
            "accounts.google.com",
            "8.8.8.8",
            "2606:4700::1",
        ] {
            let cert = rogue_cert(t.path(), name);
            assert!(!client_accepts(t.path(), &cert, name), "{name}");
        }
    }

    #[test]
    fn ca_signs_private_network_names() {
        let t = tempfile::tempdir().unwrap();
        ensure_certs(t.path(), &["orca.lan".into()]).unwrap();
        for name in [
            "localhost",
            "nas.local",
            "printer.home.arpa",
            "orca.internal",
            "127.0.0.1",
            "10.1.2.3",
            "172.20.0.5",
            "192.168.7.7",
            "169.254.3.4",
            "100.101.102.103",
            "::1",
            "fd00::1",
            "fe80::1",
        ] {
            let cert = rogue_cert(t.path(), name);
            assert!(client_accepts(t.path(), &cert, name), "{name}");
        }
    }

    #[test]
    fn names_given_when_the_ca_is_made_stay_signable() {
        let t = tempfile::tempdir().unwrap();
        let names = ["orca.example.org", "203.0.113.7", "nas"];
        let a = ensure_certs(t.path(), &names.map(String::from)).unwrap();
        for name in names {
            assert!(
                client_accepts(t.path(), &der(&a.server_cert), name),
                "{name}"
            );
        }
        let cert = rogue_cert(t.path(), "other.example.org");
        assert!(!client_accepts(t.path(), &cert, "other.example.org"));
    }

    #[test]
    fn ca_is_for_tls_servers_only() {
        let t = tempfile::tempdir().unwrap();
        let a = ensure_certs(t.path(), &["orca.lan".into()]).unwrap();
        let c = der(&a.ca_cert);
        let (_, x) = x509_parser::parse_x509_certificate(&c).unwrap();
        let eku = x
            .extended_key_usage()
            .unwrap()
            .expect("CA has an extended key usage")
            .value;
        assert!(eku.server_auth);
        assert!(
            !(eku.any
                || eku.client_auth
                || eku.code_signing
                || eku.email_protection
                || eku.time_stamping
                || eku.ocsp_signing)
                && eku.other.is_empty()
        );
    }

    #[test]
    fn hostname_outside_the_ca_is_refused_by_name() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let a = ensure_certs(d, &["orca.lan".into()]).unwrap();
        let srv1 = fs::read(&a.server_cert).unwrap();
        let e = ensure_certs(d, &["orca.lan".into(), "public.example.com".into()]).unwrap_err();
        let msg = format!("{e:#}");
        assert!(msg.contains("public.example.com"), "{msg}");
        assert!(!msg.contains("orca.lan,"), "{msg}");
        assert_eq!(fs::read(&a.server_cert).unwrap(), srv1);
    }

    /// With no DNS SAN (an IP-only `LOC_HOSTNAMES`), clients check the subject
    /// CN against the CA's DNS constraints: Windows always, OpenSSL when the CN
    /// looks like a host name. `CN=192.168.1.50` fails OpenSSL and a free-text
    /// CN fails Windows, so the CN must be a DNS name the CA permits.
    #[test]
    fn ip_only_server_cert_has_a_subject_the_ca_permits() {
        let t = tempfile::tempdir().unwrap();
        let a = ensure_certs(t.path(), &["192.168.1.50".into()]).unwrap();
        let c = der(&a.server_cert);
        let (_, x) = x509_parser::parse_x509_certificate(&c).unwrap();
        let cn = x
            .subject()
            .iter_common_name()
            .next()
            .unwrap()
            .as_str()
            .unwrap();
        assert!(cn.contains('.') && cn.parse::<IpAddr>().is_err(), "{cn}");
        let as_dns_name = rogue_cert(t.path(), cn);
        assert!(client_accepts(t.path(), &as_dns_name, cn), "{cn}");
    }

    #[test]
    fn signable_drops_names_the_ca_cannot_sign() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let names: Vec<String> = vec!["a1b2c3d4e5f6".into(), "localhost".into()];
        // no CA yet: nothing to check against
        assert_eq!(signable(d, &names), names);
        ensure_certs(d, &["orca.lan".into()]).unwrap();
        assert_eq!(signable(d, &names), vec!["localhost".to_string()]);
    }

    /// A CA made by a version before name constraints: no limits, as before.
    fn write_legacy_ca(dir: &Path) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "LocalOrcaCloud Local CA (legacy)");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key).unwrap();
        fs::write(dir.join("ca.key"), key.serialize_pem()).unwrap();
        fs::write(dir.join("ca.crt"), cert.pem()).unwrap();
    }

    #[test]
    fn unconstrained_ca_from_an_older_version_keeps_working() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        write_legacy_ca(d);
        let ca1 = fs::read(d.join("ca.crt")).unwrap();
        let a = ensure_certs(d, &["public.example.com".into(), "8.8.8.8".into()]).unwrap();
        assert_eq!(fs::read(&a.ca_cert).unwrap(), ca1);
        verify(&a, "public.example.com");
        verify(&a, "8.8.8.8");
    }

    #[test]
    fn only_new_cas_report_as_constrained() {
        let old = tempfile::tempdir().unwrap();
        write_legacy_ca(old.path());
        assert!(!ca_is_constrained(
            &fs::read_to_string(old.path().join("ca.crt")).unwrap()
        ));
        let new = tempfile::tempdir().unwrap();
        let a = ensure_certs(new.path(), &["orca.lan".into()]).unwrap();
        assert!(ca_is_constrained(&fs::read_to_string(&a.ca_cert).unwrap()));
    }

    #[test]
    fn keys_are_0600() {
        let t = tempfile::tempdir().unwrap();
        let a = ensure_certs(t.path(), &["orca.lan".into()]).unwrap();
        for p in [t.path().join("ca.key"), a.server_key.clone()] {
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600,
                "{p:?}"
            );
        }
    }

    #[test]
    fn fingerprint_is_colon_hex_uppercase() {
        let t = tempfile::tempdir().unwrap();
        let a = ensure_certs(t.path(), &["orca.lan".into()]).unwrap();
        let f = fingerprint_sha256(&fs::read_to_string(&a.ca_cert).unwrap());
        assert_eq!(f.len(), 32 * 3 - 1);
        assert!(f.split(':').all(|p| {
            p.len() == 2
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        }));
    }

    #[test]
    fn server_cert_validity_is_at_most_397_days() {
        let t = tempfile::tempdir().unwrap();
        let a = ensure_certs(t.path(), &["orca.lan".into()]).unwrap();
        let c = der(&a.server_cert);
        let (_, x) = x509_parser::parse_x509_certificate(&c).unwrap();
        let secs = x.validity().not_after.timestamp() - x.validity().not_before.timestamp();
        assert!(secs <= 397 * 86400 + 3600, "{secs}");
    }

    #[test]
    fn renewal_decision() {
        let now = 1_700_000_000;
        assert!(!needs_renewal(now + 31 * 86400, now));
        assert!(needs_renewal(now + 30 * 86400, now));
        assert!(needs_renewal(now + 86400, now));
        assert!(needs_renewal(now - 1, now));
    }

    #[tokio::test]
    async fn renew_reloads_only_when_cert_changes() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let a = ensure_certs(d, &["orca.lan".into()]).unwrap();
        install_crypto_provider();
        let cfg = rustls_config(&a).unwrap();
        let first = cfg.get_inner();
        assert!(!renew(d, &["orca.lan".into()], &cfg).unwrap());
        assert!(Arc::ptr_eq(&first, &cfg.get_inner()));
        assert!(renew(d, &["orca.lan".into(), "orca2.lan".into()], &cfg).unwrap());
        assert!(!Arc::ptr_eq(&first, &cfg.get_inner()));
    }

    #[tokio::test]
    async fn rustls_config_loads() {
        let t = tempfile::tempdir().unwrap();
        let a = ensure_certs(t.path(), &["orca.lan".into()]).unwrap();
        install_crypto_provider();
        rustls_config(&a).unwrap();
    }
}
