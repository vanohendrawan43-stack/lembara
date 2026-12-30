use rcgen::{CertifiedKey, generate_simple_self_signed};
use std::fs;
use std::path::Path;

pub fn ensure_self_signed_cert(cert_path: &Path, key_path: &Path) -> Result<bool, String> {
    if cert_path.exists() && key_path.exists() {
        return Ok(false);
    }

    if let Some(parent) = cert_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Gagal membuat folder cert {:?}: {}", parent, e))?;
    }
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Gagal membuat folder key {:?}: {}", parent, e))?;
    }

    let mut subject_alt_names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "lembara.local".to_string(),
    ];
    if let Some(host) = sysinfo::System::host_name() {
        if !host.is_empty() && !subject_alt_names.contains(&host) {
            subject_alt_names.push(host);
        }
    }

    let CertifiedKey { cert, key_pair } = generate_simple_self_signed(subject_alt_names)
        .map_err(|e| format!("Gagal membuat self-signed TLS cert: {}", e))?;

    fs::write(cert_path, cert.pem())
        .map_err(|e| format!("Gagal menyimpan cert {:?}: {}", cert_path, e))?;
    fs::write(key_path, key_pair.serialize_pem())
        .map_err(|e| format!("Gagal menyimpan key {:?}: {}", key_path, e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));
    }

    Ok(true)
}
