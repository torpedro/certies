use anyhow::{bail, Context, Result};
use openssl::pkcs12::Pkcs12;
use openssl::pkey::PKey;
use openssl::stack::Stack;
use openssl::symm::Cipher;
use openssl::x509::X509;
use rcgen::KeyPair;
use std::fs;
use std::path::PathBuf;
use time::Duration;

use crate::ca_signer::CaSigner;
use crate::cert_reader;
use crate::store::{validate_name, Store};

pub fn run(
    store: &Store,
    client: String,
    device: String,
    validity_days: u32,
    key_password: Option<String>,
    p12_password: Option<String>,
) -> Result<()> {
    store.require_initialized()?;
    validate_name("client", &client)?;
    validate_name("device", &device)?;

    let client_dir = store.client_dir(&client, &device);
    let archive = check_existing(store, &client, &device)?;

    let signer = CaSigner::load(store)?;
    let serial = store.take_next_serial()?;

    let client_key_pair = KeyPair::generate()?;
    let key_pem = client_key_pair.serialize_pem();

    let cert_pem = signer
        .sign_client_cert(
            &format!("{client}/{device}"),
            &key_pem,
            serial,
            validity_days,
        )
        .context("failed to sign client certificate")?;

    let key_password = match key_password {
        Some(pw) => Some(pw),
        None => {
            let pw = rpassword::prompt_password(format!(
                "Key password for {client}/{device} (Enter to skip): "
            ))
            .context("failed to read key password")?;
            if pw.is_empty() {
                None
            } else {
                Some(pw)
            }
        }
    };

    let key_bytes = match key_password {
        Some(ref pw) => {
            let pkey = PKey::private_key_from_pem(key_pem.as_bytes())
                .context("cannot parse private key")?;
            pkey.private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), pw.as_bytes())
                .context("cannot encrypt private key")?
        }
        None => key_pem.as_bytes().to_vec(),
    };

    let p12_password = match p12_password {
        Some(p) => p,
        None => rpassword::prompt_password(format!("P12 password for {client}/{device}: "))
            .context("failed to read P12 password")?,
    };

    let p12_der = build_p12(
        &device,
        &key_pem,
        &cert_pem,
        signer.ca_cert_pem(),
        &p12_password,
    )
    .context("failed to build P12")?;

    let key_path = client_dir.join(format!("{device}.key"));
    let cert_path = client_dir.join(format!("{device}.crt"));
    let p12_path = client_dir.join(format!("{device}.p12"));

    let expires = chrono::DateTime::from_timestamp(
        (time::OffsetDateTime::now_utc() + Duration::days(validity_days as i64)).unix_timestamp(),
        0,
    )
    .unwrap();

    // Everything that can be prompted for or computed is done; only now touch
    // the filesystem, and undo the device directory if any step fails so that
    // a later `new` for the same device is not blocked by a half-written one.
    if let Some(ref archive) = archive {
        fs::rename(&client_dir, &archive.to).with_context(|| {
            format!(
                "cannot move {} to {}",
                client_dir.display(),
                archive.to.display()
            )
        })?;
    } else if client_dir.exists() {
        // Left empty by an earlier failed run; `check_existing` made sure.
        fs::remove_dir(&client_dir)
            .with_context(|| format!("cannot remove {}", client_dir.display()))?;
    }

    let written = (|| -> Result<()> {
        fs::create_dir_all(&client_dir)
            .with_context(|| format!("cannot create {}", client_dir.display()))?;
        write_private_bytes(&key_path, &key_bytes)?;
        fs::write(&cert_path, &cert_pem)
            .with_context(|| format!("cannot write {}", cert_path.display()))?;
        write_private_bytes(&p12_path, &p12_der)?;
        store.record_issued(&client, &device, serial, expires)
    })();
    if let Err(err) = written {
        let _ = fs::remove_dir_all(&client_dir);
        if let Some(ref archive) = archive {
            let _ = fs::rename(&archive.to, &client_dir);
        }
        return Err(err);
    }

    if let Some(ref archive) = archive {
        println!(
            "Moved revoked certificate #{} to {}",
            archive.serial,
            archive.to.display()
        );
    }
    println!("Certificate issued for {client}/{device}");
    println!("  Certificate: {}", cert_path.display());
    println!("  Private key: {}", key_path.display());
    println!("  P12 bundle:  {}", p12_path.display());
    println!("  Serial:      #{serial}");
    println!("  Valid until: {}", expires.format("%Y-%m-%d"));

    Ok(())
}

struct Archive {
    serial: u64,
    to: PathBuf,
}

/// Decides what to do with an existing directory for this device:
/// - none: go ahead;
/// - empty (left by an earlier failed run): go ahead, it will be replaced;
/// - holding a revoked certificate: go ahead, moving it aside first;
/// - anything else: refuse.
fn check_existing(store: &Store, client: &str, device: &str) -> Result<Option<Archive>> {
    let client_dir = store.client_dir(client, device);
    if !client_dir.exists() {
        return Ok(None);
    }

    let cert_path = client_dir.join(format!("{device}.crt"));
    if !cert_path.exists() {
        let is_empty = fs::read_dir(&client_dir)
            .with_context(|| format!("cannot read {}", client_dir.display()))?
            .next()
            .is_none();
        if is_empty {
            return Ok(None);
        }
        bail!(
            "{} holds files but no {device}.crt, probably from an interrupted run. \
             Check it and remove it, then try again.",
            client_dir.display()
        );
    }

    let serial = cert_reader::read_client_serial(&cert_path)
        .with_context(|| format!("cannot read serial from {}", cert_path.display()))?;
    let revoked = store
        .revoked_entries()?
        .iter()
        .any(|entry| entry.serial == serial);
    if !revoked {
        bail!("Certificate for {client}/{device} already exists. Revoke it first.");
    }

    let to = store.revoked_archive_dir(client, device, serial);
    if to.exists() {
        bail!(
            "cannot archive revoked certificate: {} already exists",
            to.display()
        );
    }
    Ok(Some(Archive { serial, to }))
}

fn build_p12(
    friendly_name: &str,
    key_pem: &str,
    cert_pem: &str,
    ca_cert_pem: &str,
    password: &str,
) -> Result<Vec<u8>> {
    let pkey =
        PKey::private_key_from_pem(key_pem.as_bytes()).context("cannot parse private key")?;
    let cert = X509::from_pem(cert_pem.as_bytes()).context("cannot parse certificate")?;
    let ca = X509::from_pem(ca_cert_pem.as_bytes()).context("cannot parse CA certificate")?;

    let mut ca_chain = Stack::new().context("cannot create cert stack")?;
    ca_chain.push(ca).context("cannot push CA onto stack")?;

    let p12 = Pkcs12::builder()
        .name(friendly_name)
        .pkey(&pkey)
        .cert(&cert)
        .ca(ca_chain)
        .build2(password)
        .context("cannot build P12")?;

    p12.to_der().context("cannot serialise P12 to DER")
}

fn write_private_bytes(path: &std::path::Path, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .and_then(|mut f| {
                use std::io::Write;
                f.write_all(data)
            })
            .with_context(|| format!("cannot write {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data).with_context(|| format!("cannot write {}", path.display()))?;
    }
    Ok(())
}
