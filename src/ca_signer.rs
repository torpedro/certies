use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkey::{Id, PKey, Private};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, CrlNumber, ExtendedKeyUsage, KeyUsage,
};
use openssl::x509::{X509Builder, X509CrlBuilder, X509NameBuilder, X509RevokedBuilder, X509};
use rcgen::{Issuer, KeyPair};

use crate::store::Store;

pub struct CrlEntry {
    pub serial: u64,
    pub revoked_at: DateTime<Utc>,
}

// One signer is constructed per run and moved into place, so the size
// difference between variants does not justify boxing.
#[allow(clippy::large_enum_variant)]
pub enum CaSigner {
    Ecdsa {
        ca_issuer: Issuer<'static, KeyPair>,
        ca_cert_pem: String,
    },
    Rsa {
        ca_pkey: PKey<Private>,
        ca_x509: X509,
        ca_cert_pem: String,
    },
}

impl CaSigner {
    pub fn load(store: &Store) -> Result<Self> {
        let ca_cert_pem = store.read_ca_cert_pem()?;
        let ca_key_pem = store.read_ca_key_pem()?;

        let pkey = PKey::private_key_from_pem(ca_key_pem.as_bytes())
            .context("cannot parse CA private key")?;

        match pkey.id() {
            Id::RSA => {
                let ca_x509 = X509::from_pem(ca_cert_pem.as_bytes())
                    .context("cannot parse CA certificate")?;
                Ok(CaSigner::Rsa {
                    ca_pkey: pkey,
                    ca_x509,
                    ca_cert_pem,
                })
            }
            _ => {
                let ca_key_pair =
                    KeyPair::from_pem(&ca_key_pem).context("cannot load CA key into rcgen")?;
                let ca_issuer = Issuer::from_ca_cert_pem(&ca_cert_pem, ca_key_pair)
                    .context("cannot load CA cert into rcgen")?;
                Ok(CaSigner::Ecdsa {
                    ca_issuer,
                    ca_cert_pem,
                })
            }
        }
    }

    pub fn ca_cert_pem(&self) -> &str {
        match self {
            CaSigner::Ecdsa { ca_cert_pem, .. } => ca_cert_pem,
            CaSigner::Rsa { ca_cert_pem, .. } => ca_cert_pem,
        }
    }

    /// Sign a client certificate. Returns the certificate PEM.
    /// The client key is always generated as ECDSA P-256 by the caller.
    pub fn sign_client_cert(
        &self,
        cn: &str,
        client_key_pem: &str,
        serial: u64,
        validity_days: u32,
    ) -> Result<String> {
        match self {
            CaSigner::Ecdsa { ca_issuer, .. } => {
                ecdsa_sign_client_cert(ca_issuer, cn, client_key_pem, serial, validity_days)
            }
            CaSigner::Rsa {
                ca_pkey, ca_x509, ..
            } => rsa_sign_client_cert(ca_pkey, ca_x509, cn, client_key_pem, serial, validity_days),
        }
    }

    /// Sign a CRL. Returns the CRL PEM.
    pub fn sign_crl(
        &self,
        entries: &[CrlEntry],
        validity_days: u32,
        crl_number: u64,
    ) -> Result<String> {
        match self {
            CaSigner::Ecdsa { ca_issuer, .. } => {
                ecdsa_sign_crl(ca_issuer, entries, validity_days, crl_number)
            }
            CaSigner::Rsa {
                ca_pkey, ca_x509, ..
            } => rsa_sign_crl(ca_pkey, ca_x509, entries, validity_days, crl_number),
        }
    }
}

// ── ECDSA path (rcgen) ────────────────────────────────────────────────────────

fn ecdsa_sign_client_cert(
    ca_issuer: &Issuer<'_, KeyPair>,
    cn: &str,
    client_key_pem: &str,
    serial: u64,
    validity_days: u32,
) -> Result<String> {
    use rcgen::{
        CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, SerialNumber,
    };
    use time::Duration;

    let client_key_pair = KeyPair::from_pem(client_key_pem)?;
    let now = time::OffsetDateTime::now_utc();

    let mut params = CertificateParams::new(vec![])?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params.not_before = now;
    params.not_after = now + Duration::days(validity_days as i64);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.serial_number = Some(SerialNumber::from(serial));

    let cert = params.signed_by(&client_key_pair, ca_issuer)?;
    Ok(cert.pem())
}

fn ecdsa_sign_crl(
    ca_issuer: &Issuer<'_, KeyPair>,
    entries: &[CrlEntry],
    validity_days: u32,
    crl_number: u64,
) -> Result<String> {
    use rcgen::{
        CertificateRevocationListParams, KeyIdMethod, RevocationReason, RevokedCertParams,
        SerialNumber,
    };
    use time::Duration;

    let now = time::OffsetDateTime::now_utc();
    let next_update = now + Duration::days(validity_days as i64);

    let revoked_certs = entries
        .iter()
        .map(|e| RevokedCertParams {
            serial_number: SerialNumber::from(e.serial),
            revocation_time: time::OffsetDateTime::from_unix_timestamp(e.revoked_at.timestamp())
                .unwrap(),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        })
        .collect();

    let crl_params = CertificateRevocationListParams {
        this_update: now,
        next_update,
        crl_number: SerialNumber::from(crl_number),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: KeyIdMethod::Sha256,
    };

    let crl = crl_params.signed_by(ca_issuer)?;
    Ok(crl.pem()?)
}

// ── RSA path (openssl) ────────────────────────────────────────────────────────

fn rsa_sign_client_cert(
    ca_pkey: &PKey<Private>,
    ca_x509: &X509,
    cn: &str,
    client_key_pem: &str,
    serial: u64,
    validity_days: u32,
) -> Result<String> {
    let client_pkey =
        PKey::private_key_from_pem(client_key_pem.as_bytes()).context("cannot parse client key")?;

    let mut subject = X509NameBuilder::new()?;
    subject.append_entry_by_text("CN", cn)?;
    let subject = subject.build();

    let serial_bn = BigNum::from_slice(&serial.to_be_bytes())?;
    let serial_asn1 = Asn1Integer::from_bn(&serial_bn)?;

    let not_before = Asn1Time::from_unix(Utc::now().timestamp())?;
    let not_after = Asn1Time::from_unix(
        (Utc::now() + chrono::Duration::days(validity_days as i64)).timestamp(),
    )?;

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    builder.set_serial_number(&serial_asn1)?;
    builder.set_subject_name(&subject)?;
    builder.set_issuer_name(ca_x509.subject_name())?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;
    builder.set_pubkey(&client_pkey)?;
    builder.append_extension(BasicConstraints::new().build()?)?;
    builder.append_extension(KeyUsage::new().digital_signature().build()?)?;
    builder.append_extension(ExtendedKeyUsage::new().client_auth().build()?)?;
    builder.sign(ca_pkey, MessageDigest::sha256())?;

    let cert = builder.build();
    Ok(String::from_utf8(cert.to_pem()?)?)
}

fn rsa_sign_crl(
    ca_pkey: &PKey<Private>,
    ca_x509: &X509,
    entries: &[CrlEntry],
    validity_days: u32,
    crl_number: u64,
) -> Result<String> {
    let now = Utc::now();
    let this_update = Asn1Time::from_unix(now.timestamp())?;
    let next_update =
        Asn1Time::from_unix((now + chrono::Duration::days(validity_days as i64)).timestamp())?;

    let mut builder = X509CrlBuilder::new()?;
    builder.set_issuer_name(ca_x509.subject_name())?;
    builder.set_last_update(&this_update)?;
    builder.set_next_update(&next_update)?;

    for entry in entries {
        let serial_bn = BigNum::from_slice(&entry.serial.to_be_bytes())?;
        let serial = Asn1Integer::from_bn(&serial_bn)?;
        let revoked_at = Asn1Time::from_unix(entry.revoked_at.timestamp())?;
        let mut revoked = X509RevokedBuilder::new()?;
        revoked.set_serial_number(&serial)?;
        revoked.set_revocation_date(&revoked_at)?;
        builder.add_revoked(revoked.build())?;
    }

    // RFC 5280 requires both; the builder refuses to finish without them.
    // The key identifier is copied from the CA's subjectKeyIdentifier, and the
    // CA's issuer and serial are used instead if it has none.
    let dummy = X509Builder::new()?;
    let ctx = dummy.x509v3_context(Some(ca_x509), None);
    builder.append_extension(
        AuthorityKeyIdentifier::new()
            .keyid(false)
            .issuer(false)
            .build(&ctx)?,
    )?;
    builder.append_extension(
        CrlNumber::new(BigNum::from_slice(&crl_number.to_be_bytes())?)?.build()?,
    )?;

    builder.sort()?;
    builder.sign(ca_pkey, MessageDigest::sha256())?;
    let crl = builder.build()?;

    String::from_utf8(crl.to_pem()?).context("CRL PEM was not valid UTF-8")
}
