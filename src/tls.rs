use anyhow::{Result, ensure};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject},
    },
};

pub struct Trust {
    pub pem: String,
    pub fingerprint: String,
    acceptors: HashMap<String, TlsAcceptor>,
    signer: Option<zeroize::Zeroizing<String>>,
    issued: time::OffsetDateTime,
}
pub fn fingerprint(pem: &str) -> Result<String> {
    ensure!(pem.matches("-----BEGIN").count() == 1 && !pem.contains("PRIVATE KEY"));
    let bytes = Sha256::digest(CertificateDer::from_pem_slice(pem.as_bytes())?.as_ref());
    Ok(format!(
        "SHA256:{}",
        bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    ))
}
impl Trust {
    pub(crate) fn artifact_acceptor(&self, host: &str) -> Result<TlsAcceptor> {
        let key = self
            .signer
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("CA unavailable"))?;
        let mut trust = Self::new(vec![host.to_owned()], Some((&self.pem, key)))?;
        trust
            .acceptors
            .remove(host)
            .ok_or_else(|| anyhow::anyhow!("no TLS"))
    }
    pub fn acceptor(&self, host: &str) -> Result<TlsAcceptor> {
        let tls = self
            .acceptors
            .get(host)
            .ok_or_else(|| anyhow::anyhow!("unknown host"))?;
        if let Some(key) = &self.signer
            && time::OffsetDateTime::now_utc() - self.issued > time::Duration::hours(12)
        {
            let mut renewed = Self::new(vec![host.to_string()], Some((&self.pem, key)))?;
            return renewed
                .acceptors
                .remove(host)
                .ok_or_else(|| anyhow::anyhow!("unknown host"));
        }
        Ok(tls.clone())
    }
    pub fn new(hosts: Vec<String>, pair: Option<(&str, &str)>) -> Result<Self> {
        let (key, params) = if let Some((pem, key)) = pair {
            (
                KeyPair::from_pem(key)?,
                CertificateParams::from_ca_cert_pem(pem)?,
            )
        } else {
            let mut params = CertificateParams::default();
            params.distinguished_name = DistinguishedName::new();
            params
                .distinguished_name
                .push(DnType::CommonName, "Runvault local issuer");
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::DigitalSignature,
            ];
            (KeyPair::generate()?, params)
        };
        let ca = params.self_signed(&key)?;
        let pem = pair.map(|p| p.0.to_owned()).unwrap_or_else(|| ca.pem());
        let mut acceptors = HashMap::new();
        for host in hosts {
            let leaf_key = KeyPair::generate()?;
            let mut params = CertificateParams::new(vec![host.clone()])?;
            params.use_authority_key_identifier_extension = true;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(5);
            params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(1);
            let leaf = params.signed_by(&leaf_key, &ca, &key)?;
            let config = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf.der().clone()],
                    PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
                )?;
            // Verify that the supplied public trust anchor matches the signing key.
            use tokio_rustls::rustls::{
                RootCertStore,
                client::{WebPkiServerVerifier, danger::ServerCertVerifier},
                pki_types::{ServerName, UnixTime},
            };
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from_pem_slice(pem.as_bytes())?)?;
            WebPkiServerVerifier::builder(Arc::new(roots))
                .build()?
                .verify_server_cert(
                    leaf.der(),
                    &[],
                    &ServerName::try_from(host.clone())?,
                    &[],
                    UnixTime::now(),
                )?;
            acceptors.insert(host, TlsAcceptor::from(Arc::new(config)));
        }
        Ok(Self {
            fingerprint: fingerprint(&pem)?,
            pem,
            acceptors,
            signer: pair.map(|(_, key)| zeroize::Zeroizing::new(key.to_owned())),
            issued: time::OffsetDateTime::now_utc(),
        })
    }
}
