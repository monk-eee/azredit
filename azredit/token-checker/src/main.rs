//! Started by `redis-server`, which asks one question at a time over this
//! program's standard input: is this password a valid Entra token for this
//! username? See `src/azredit.c` for the message format.

#[cfg(unix)]
mod auth;

#[cfg(not(unix))]
fn main() {
    eprintln!("azredit runs in a Linux container");
    std::process::exit(1);
}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    match unix::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("azredit-token-checker: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
mod unix {
    use crate::auth::Authenticator;
    use azuniverse_clock::SystemClock;
    use azuniverse_identity::{
        JwksCache, RemoteJwksOptions, RemoteJwksValidator, ValidationMode, ValidatorConfig,
    };
    use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
    use ohno::{AppError, IntoAppError as _};
    use std::os::fd::AsFd as _;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::UnixStream;

    /// Audiences Entra issues for `https://redis.azure.com/.default` and for
    /// the Azure Redis application ID.
    const AUDIENCES: [&str; 2] = [
        "https://redis.azure.com",
        "acca5fbb-b7e4-4009-81f1-37e38fd66d78",
    ];
    /// Redis enforces its own, smaller limit on tokens.
    const MAX_PART: u32 = 128 * 1024;

    pub fn run() -> Result<(), AppError> {
        let mut args = std::env::args().skip(1);
        let jwks_url = args
            .next()
            .ok_or_else(|| AppError::new("usage: azredit-token-checker JWKS_URL ISSUER..."))?;
        let issuers: Vec<String> = args.collect();
        let input = std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .into_app_err("cannot open the connection to redis-server")?;
        disable_seismograph_recording();
        block_on_with(&BootOptions::new("azredit-token-checker"), |_| async move {
            let stream = std::os::unix::net::UnixStream::from(input);
            stream
                .set_nonblocking(true)
                .into_app_err("must be started by redis-server")?;
            let mut stream =
                UnixStream::from_std(stream).into_app_err("must be started by redis-server")?;
            let authenticator = authenticator(&jwks_url, issuers).await?;
            while let Ok((username, token)) = question(&mut stream).await {
                let left = match (std::str::from_utf8(&username), std::str::from_utf8(&token)) {
                    (Ok(username), Ok(token)) => authenticator.check(username, token).await,
                    _ => None,
                };
                let valid_ms = left.map_or(0, |left| i64::try_from(left.as_millis()).unwrap_or(0));
                stream
                    .write_all(&valid_ms.to_ne_bytes())
                    .await
                    .into_app_err("redis-server went away")?;
            }
            Ok(())
        })
        .into_app_err("cannot start")?
    }

    async fn question(stream: &mut UnixStream) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
        let mut lengths = [0_u8; 8];
        stream.read_exact(&mut lengths).await?;
        let [a, b, c, d, e, f, g, h] = lengths;
        let username = u32::from_ne_bytes([a, b, c, d]);
        let token = u32::from_ne_bytes([e, f, g, h]);
        if username > MAX_PART || token > MAX_PART {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        let mut parts = (vec![0; username as usize], vec![0; token as usize]);
        stream.read_exact(&mut parts.0).await?;
        stream.read_exact(&mut parts.1).await?;
        Ok(parts)
    }

    async fn authenticator(
        jwks_url: &str,
        issuers: Vec<String>,
    ) -> Result<Authenticator, AppError> {
        let clock = Arc::new(SystemClock);
        let options = RemoteJwksOptions::default();
        let http_clock = tick::Clock::new_tokio();
        let client = azuniverse_http::client(&http_clock, options.attempt_timeout)
            .into_app_err("cannot create the key client")?;
        let uri = azuniverse_http::Uri::try_from(jwks_url).into_app_err("invalid key URL")?;
        let cache = Arc::new(
            JwksCache::new(client, uri, http_clock, options).into_app_err("invalid key URL")?,
        );
        // Unknown keys are fetched on first use, so Entra may start later.
        if let Err(error) = cache.refresh().await {
            eprintln!("signing keys are not available yet: {error}");
        }
        let validator = RemoteJwksValidator::new(
            ValidatorConfig {
                mode: ValidationMode::Jwks,
                issuers,
                audiences: AUDIENCES.map(str::to_owned).to_vec(),
                ..ValidatorConfig::default()
            },
            cache,
            clock.clone(),
        )
        .into_app_err("invalid token settings")?;
        Ok(Authenticator::new(validator, clock))
    }
}
