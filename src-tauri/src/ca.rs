//! The per-machine root certificate that lets the proxy read AI traffic on this machine.

use hudsucker::{
    certificate_authority::RcgenAuthority,
    rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, date_time_ymd},
    rustls::crypto::aws_lc_rs,
};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

pub const CA_NAME: &str = "GhostPrompt Local CA";

pub struct Ca {
    pub dir: PathBuf,
    pub cert_pem: String,
    key_pem: String,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

impl Ca {
    /// Loads the CA from `<data>/certs`, creating a unique one on first run.
    pub fn load_or_create(data: &Path) -> Result<Self, BoxError> {
        let dir = data.join("certs");
        let (crt, key_path) = (dir.join("ca.crt"), dir.join("ca.key"));
        if let (Ok(cert_pem), Ok(key_pem)) = (fs::read_to_string(&crt), fs::read_to_string(&key_path)) {
            let ca = Self { dir, cert_pem, key_pem };
            ca.issuer()?; // refuse to start on damaged files instead of failing per connection
            return Ok(ca);
        }

        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, CA_NAME);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        // Fixed dates: the crate that knows today's date is not needed for anything else.
        params.not_before = date_time_ymd(2026, 1, 1);
        params.not_after = date_time_ymd(2036, 1, 1);
        let key = KeyPair::generate()?;
        let ca = Self { cert_pem: params.self_signed(&key)?.pem(), key_pem: key.serialize_pem(), dir };
        fs::create_dir_all(&ca.dir)?;
        write_private(&key_path, &ca.key_pem)?;
        fs::write(crt, &ca.cert_pem)?;
        Ok(ca)
    }

    fn issuer(&self) -> Result<Issuer<'static, KeyPair>, BoxError> {
        Ok(Issuer::from_ca_cert_pem(&self.cert_pem, KeyPair::from_pem(&self.key_pem)?)?)
    }

    pub fn authority(&self) -> Result<RcgenAuthority, BoxError> {
        Ok(RcgenAuthority::new(self.issuer()?, 1_000, aws_lc_rs::default_provider()))
    }
}

/// On Windows the file inherits the ACL of %LOCALAPPDATA%: this user, administrators, SYSTEM.
fn write_private(path: &Path, text: &str) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(text.as_bytes())
}

/// The public Mozilla roots. `REQUESTS_CA_BUNDLE` replaces Python's own list, so a file holding
/// only our CA would break every other HTTPS site.
pub fn public_roots_pem() -> String {
    let certs: Vec<_> =
        webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().map(|der| pem::Pem::new("CERTIFICATE", der.to_vec())).collect();
    pem::encode_many(&certs)
}

/// DER form of the first certificate in a PEM file.
pub fn der(cert_pem: &str) -> Vec<u8> {
    pem::parse(cert_pem).map(|p| p.into_contents()).unwrap_or_default()
}
