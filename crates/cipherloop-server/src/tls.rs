//! Built-in HTTPS: a certificate chain and private key loaded from PEM files, reloadable while
//! serving (for example after a certificate renewal).

use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use axum::Router;
use axum_server::{Handle, tls_rustls::RustlsConfig};

/// The server certificate. Clones share the loaded certificate, so a reload through any clone
/// applies to every connection accepted afterwards.
#[derive(Clone)]
pub struct Tls {
    cert: PathBuf,
    key: PathBuf,
    config: RustlsConfig,
}

impl Tls {
    /// Loads and checks the certificate chain and the private key (which must match).
    pub async fn load(cert: &Path, key: &Path) -> Result<Self> {
        let (cert_pem, key_pem) = read_pem(cert, key)?;
        let config = RustlsConfig::from_pem(cert_pem, key_pem)
            .await
            .with_context(|| context(cert, key))?;
        Ok(Tls {
            cert: cert.to_owned(),
            key: key.to_owned(),
            config,
        })
    }

    /// Re-reads both files. On error the current certificate stays in use.
    pub async fn reload(&self) -> Result<()> {
        let (cert_pem, key_pem) = read_pem(&self.cert, &self.key)?;
        self.config
            .reload_from_pem(cert_pem, key_pem)
            .await
            .with_context(|| context(&self.cert, &self.key))
    }

    /// Reloads the certificate on every SIGHUP, logging the outcome.
    #[cfg(unix)]
    pub fn reload_on_sighup(&self) -> io::Result<()> {
        use tokio::signal::unix::{SignalKind, signal};
        let mut hup = signal(SignalKind::hangup())?;
        let tls = self.clone();
        tokio::spawn(async move {
            while hup.recv().await.is_some() {
                match tls.reload().await {
                    Ok(()) => {
                        tracing::info!(cert = %tls.cert.display(), "TLS certificate reloaded")
                    }
                    Err(e) => tracing::error!(
                        "TLS certificate reload failed, still serving the previous one: {e:#}"
                    ),
                }
            }
        });
        Ok(())
    }
}

fn read_pem(cert: &Path, key: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let cert_pem = std::fs::read(cert)
        .with_context(|| format!("reading TLS certificate {}", cert.display()))?;
    let key_pem =
        std::fs::read(key).with_context(|| format!("reading TLS private key {}", key.display()))?;
    ensure!(
        String::from_utf8_lossy(&cert_pem).contains("-----BEGIN CERTIFICATE-----"),
        "{} contains no PEM certificate",
        cert.display()
    );
    Ok((cert_pem, key_pem))
}

fn context(cert: &Path, key: &Path) -> String {
    format!(
        "loading TLS certificate {} with key {}",
        cert.display(),
        key.display()
    )
}

/// Serves `app` over HTTPS on `listener` until `handle` shuts it down.
pub async fn serve_tls(
    listener: std::net::TcpListener,
    app: Router,
    tls: &Tls,
    handle: Handle<SocketAddr>,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    axum_server::from_tcp_rustls(listener, tls.config.clone())?
        .handle(handle)
        .serve(app.into_make_service())
        .await
}
