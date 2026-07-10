use anyhow::{Context, Result};
use opaque_ke::ServerSetup;
use opaque_ke::argon2::Argon2;
use opaque_ke::ciphersuite::CipherSuite;
use std::{io::Read, path};
use tokio::{fs, io::AsyncWriteExt};
use tracing::info;

const OPAQUE_SECRETS_FILEPATH: &str = "var/lib/not_so_public_chat/secrets/opaque";

#[allow(dead_code)]
pub struct DefaultCipherSuit;

impl CipherSuite for DefaultCipherSuit {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;

    type Ksf = Argon2<'static>;
}

pub async fn setup_server() -> Result<ServerSetup<DefaultCipherSuit>> {
    let f = std::fs::File::open(OPAQUE_SECRETS_FILEPATH);
    if let Err(_) = f {
        info!("Starting OPAQUE Secrets");
        if let Some(parent) = path::Path::new(OPAQUE_SECRETS_FILEPATH).parent() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .await
                .with_context(|| format!("can't create secrets dir: {}", parent.display()))?;
        }

        let mut rng = rand::rngs::OsRng;
        let server = ServerSetup::<DefaultCipherSuit>::new(&mut rng);

        let mut opaque_secret_file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .mode(0o600)
            .open(OPAQUE_SECRETS_FILEPATH)
            .await
            .with_context(|| {
                format!(
                    "can't create opaque_secrets file: {}",
                    OPAQUE_SECRETS_FILEPATH
                )
            })?;

        opaque_secret_file
            .write_all(server.serialize().as_slice())
            .await?;
        drop(opaque_secret_file);

        return Ok(server);
    }
    info!("Loading OPAQUE Secrets");

    let mut buff = Vec::new();
    f.unwrap().read_to_end(&mut buff)?;

    let server = ServerSetup::<DefaultCipherSuit>::deserialize(&buff as &[u8])?;
    return Ok(server);
}
