mod cose;
mod crypto;

use anyhow::{bail, ensure, Context, Result};
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str =
    "Usage: tinycvt --signature FILE --root FILE [--payload FILE] [--signer-cn NAME]\n\
     Verify a direct COSE_Sign1 signature against explicit X.509 roots.\n\
     Supply --payload for a detached signature; omit it for an attached payload.";

#[derive(Default)]
struct Options {
    signature: Option<PathBuf>,
    root: Option<PathBuf>,
    payload: Option<PathBuf>,
    signer_cn: Option<String>,
}

fn options(args: impl IntoIterator<Item = OsString>) -> Result<Option<Options>> {
    let mut args = args.into_iter();
    let Some(mut arg) = args.next() else {
        bail!("{USAGE}");
    };
    if arg == "--help" || arg == "-h" {
        ensure!(args.next().is_none(), "{USAGE}");
        return Ok(None);
    }

    let mut opts = Options::default();
    loop {
        let value = || format!("missing value for {}", arg.to_string_lossy());
        match arg.to_str() {
            Some("--signature") if opts.signature.is_none() => {
                opts.signature = Some(args.next().with_context(value)?.into());
            }
            Some("--root") if opts.root.is_none() => {
                opts.root = Some(args.next().with_context(value)?.into());
            }
            Some("--payload") if opts.payload.is_none() => {
                opts.payload = Some(args.next().with_context(value)?.into());
            }
            Some("--signer-cn") if opts.signer_cn.is_none() => {
                opts.signer_cn = Some(
                    args.next()
                        .with_context(value)?
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("--signer-cn must be UTF-8"))?,
                );
            }
            _ => bail!("unknown or repeated option {arg:?}\n{USAGE}"),
        }
        match args.next() {
            Some(next) => arg = next,
            None => return Ok(Some(opts)),
        }
    }
}

fn open(path: &Path) -> Result<File> {
    File::open(path).with_context(|| format!("opening {}", path.display()))
}

fn verify(opts: Options) -> Result<()> {
    let path = opts.signature.as_deref().context("missing --signature")?;
    let root = opts.root.as_deref().context("missing --root")?;
    let mut input = open(path)?;
    ensure!(
        input.metadata()?.is_file(),
        "signature must be a regular file"
    );
    let mut prefix = Vec::new();
    (&mut input)
        .take(cose::MAX_PREFIX as u64)
        .read_to_end(&mut prefix)
        .context("reading COSE header")?;
    let envelope = cose::Envelope::parse(&prefix).context("invalid COSE_Sign1 header")?;
    ensure!(
        envelope.payload_len.is_some() != opts.payload.is_some(),
        "detached signatures require --payload; attached signatures forbid it"
    );
    let payload_offset = envelope.payload_offset as u64;
    let trailer_offset = payload_offset
        .checked_add(envelope.payload_len.unwrap_or(0))
        .context("payload length exceeds file offsets")?;
    ensure!(
        trailer_offset < input.metadata()?.len(),
        "COSE_Sign1 payload or signature is truncated"
    );
    input.seek(SeekFrom::Start(trailer_offset))?;
    let mut tail = Vec::new();
    (&mut input)
        .take(cose::MAX_TRAILER as u64 + 1)
        .read_to_end(&mut tail)
        .context("reading COSE signature")?;
    let signature = cose::signature(&tail).context("invalid COSE_Sign1 signature field")?;

    let mut roots = Vec::new();
    const ROOT_LIMIT: u64 = 1024 * 1024;
    open(root)?
        .take(ROOT_LIMIT + 1)
        .read_to_end(&mut roots)
        .context("reading trust roots")?;
    ensure!(roots.len() as u64 <= ROOT_LIMIT, "trust roots exceed 1 MiB");
    let key = crypto::trusted_key(&envelope, &roots, opts.signer_cn.as_deref())?;
    let mut verifier = envelope.alg.verifier(&key)?;

    if let Some(len) = envelope.payload_len {
        input.seek(SeekFrom::Start(payload_offset))?;
        verifier.update(&envelope.sig_prefix(len))?;
        crypto::stream(&mut verifier, &mut input, len)?;
    } else if let Some(path) = opts.payload {
        let mut payload = open(&path)?;
        let meta = payload.metadata().context("reading payload size")?;
        ensure!(meta.is_file(), "payload must be a regular file");
        verifier.update(&envelope.sig_prefix(meta.len()))?;
        crypto::stream(&mut verifier, &mut payload, meta.len())?;
        ensure!(!has_more(&mut payload)?, "payload grew during verification");
    }

    envelope.alg.finish(&mut verifier, signature)
}

fn has_more(input: &mut impl Read) -> Result<bool> {
    loop {
        match input.read(&mut [0]) {
            Ok(n) => return Ok(n != 0),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error).context("checking payload length"),
        }
    }
}

fn main() -> ExitCode {
    match options(std::env::args_os().skip(1)) {
        Ok(None) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Some(opts)) => match verify(opts) {
            Ok(()) => {
                println!("Signature verified.");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("tinycvt: {error:#}");
                ExitCode::FAILURE
            }
        },
        Err(error) => {
            eprintln!("tinycvt: {error:#}");
            ExitCode::from(2)
        }
    }
}
