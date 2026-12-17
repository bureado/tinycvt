use crate::cose::Envelope;
use anyhow::{bail, ensure, Context, Result};
use foreign_types::ForeignType;
use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::hash::{hash, MessageDigest};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Public};
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Verifier};
use openssl::stack::Stack;
use openssl::x509::{store::X509StoreBuilder, verify::X509VerifyParam, X509StoreContext, X509};
use std::io::Read;

#[derive(Clone, Copy)]
pub enum Algorithm {
    Ec(Nid, usize, fn() -> MessageDigest),
    Rsa(Padding, fn() -> MessageDigest),
}

impl Algorithm {
    pub fn from_cose(id: i64) -> Result<Self> {
        let alg = match id {
            // ES256/ES384/ES512 (RFC 9053) and fully-specified ESP256/ESP384/ESP512 (RFC 9864).
            // ES256K (secp256k1) is -47 and deliberately unsupported.
            -7 | -9 => Self::Ec(Nid::X9_62_PRIME256V1, 32, MessageDigest::sha256),
            -35 | -51 => Self::Ec(Nid::SECP384R1, 48, MessageDigest::sha384),
            -36 | -52 => Self::Ec(Nid::SECP521R1, 66, MessageDigest::sha512),
            -37 => Self::Rsa(Padding::PKCS1_PSS, MessageDigest::sha256),
            -38 => Self::Rsa(Padding::PKCS1_PSS, MessageDigest::sha384),
            -39 => Self::Rsa(Padding::PKCS1_PSS, MessageDigest::sha512),
            -257 => Self::Rsa(Padding::PKCS1, MessageDigest::sha256),
            -258 => Self::Rsa(Padding::PKCS1, MessageDigest::sha384),
            -259 => Self::Rsa(Padding::PKCS1, MessageDigest::sha512),
            _ => bail!("unsupported COSE algorithm {id}"),
        };
        Ok(alg)
    }

    pub fn verifier(self, key: &PKey<Public>) -> Result<Verifier<'_>> {
        match self {
            Self::Ec(curve, _, digest) => {
                ensure!(key.id() == Id::EC, "expected an EC signing key");
                let ec = key.ec_key()?;
                ensure!(
                    ec.group().curve_name() == Some(curve),
                    "wrong EC curve for alg"
                );
                ec.check_key().context("invalid EC signing key")?;
                Ok(Verifier::new(digest(), key)?)
            }
            Self::Rsa(padding, digest) => {
                ensure!(
                    key.id() == Id::RSA
                        || (key.id() == Id::RSA_PSS && padding == Padding::PKCS1_PSS),
                    "wrong RSA key type for alg"
                );
                ensure!(
                    (2048..=8192).contains(&key.bits()),
                    "unsupported RSA key size"
                );
                let mut verifier = Verifier::new(digest(), key)?;
                verifier.set_rsa_padding(padding)?;
                if padding == Padding::PKCS1_PSS {
                    verifier.set_rsa_mgf1_md(digest())?;
                    verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
                }
                Ok(verifier)
            }
        }
    }

    pub fn finish(self, verifier: &mut Verifier<'_>, signature: &[u8]) -> Result<()> {
        let der;
        let signature = if let Self::Ec(_, width, _) = self {
            ensure!(
                signature.len() == 2 * width,
                "invalid ECDSA signature length"
            );
            let (r, s) = signature.split_at(width);
            der =
                EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?
                    .to_der()?;
            &der
        } else {
            signature
        };
        ensure!(
            verifier.verify(signature)?,
            "signature does not match the payload"
        );
        Ok(())
    }
}

pub fn trusted_key(
    envelope: &Envelope<'_>,
    roots: &[u8],
    cn: Option<&str>,
) -> Result<PKey<Public>> {
    let (leaf_der, intermediates) = envelope
        .chain
        .split_first()
        .context("missing signing certificate")?;
    if let Some((alg, expected)) = envelope.thumbprint {
        let digest = match alg {
            -16 => MessageDigest::sha256(),
            -43 => MessageDigest::sha384(),
            -44 => MessageDigest::sha512(),
            _ => bail!("unsupported x5t hash algorithm {alg}"),
        };
        ensure!(
            hash(digest, leaf_der)?.as_ref() == expected,
            "x5t does not match the signing certificate"
        );
    }

    let leaf = der_cert(leaf_der).context("invalid signing certificate")?;
    let mut chain = Stack::new()?;
    for cert in intermediates {
        chain.push(der_cert(cert).context("invalid chain certificate")?)?;
    }
    let mut store = X509StoreBuilder::new()?;
    let mut params = X509VerifyParam::new()?;
    params.set_auth_level(2);
    store.set_param(&params)?;
    let roots = if roots.starts_with(b"\x30") {
        vec![der_cert(roots).context("invalid DER trust root")?]
    } else {
        X509::stack_from_pem(roots).context("invalid PEM trust roots")?
    };
    ensure!(!roots.is_empty(), "no trusted root certificates found");
    for root in roots {
        store.add_cert(root)?;
    }
    let mut ctx = X509StoreContext::new()?;
    ctx.init(&store.build(), &leaf, &chain, |ctx| {
        Ok(if ctx.verify_cert()? {
            None
        } else {
            Some(ctx.error())
        })
    })
    .context("building certificate chain")?
    .map_or(Ok(()), |error| {
        Err(anyhow::anyhow!("untrusted certificate chain: {error}"))
    })?;

    // The certificate is live and validated. OpenSSL returns all bits set when Key Usage is absent.
    let usage = unsafe { openssl_sys::X509_get_key_usage(leaf.as_ptr()) };
    ensure!(
        usage & openssl_sys::X509v3_KU_DIGITAL_SIGNATURE != 0,
        "signing certificate does not permit digital signatures"
    );
    if let Some(expected) = cn {
        let mut entries = leaf.subject_name().entries_by_nid(Nid::COMMONNAME);
        let actual = entries
            .next()
            .context("signing certificate has no common name")?;
        ensure!(
            entries.next().is_none() && actual.data().to_string()? == expected,
            "signing certificate common name does not match"
        );
    }
    Ok(leaf.public_key()?)
}

fn der_cert(bytes: &[u8]) -> Result<X509> {
    let cert = X509::from_der(bytes)?;
    ensure!(
        cert.to_der()? == bytes,
        "expected exactly one DER certificate"
    );
    Ok(cert)
}

pub fn stream(verifier: &mut Verifier<'_>, reader: &mut impl Read, mut len: u64) -> Result<()> {
    let mut buf = [0; 64 * 1024];
    while len != 0 {
        let n = len.min(buf.len() as u64) as usize;
        reader
            .read_exact(&mut buf[..n])
            .context("reading signed payload")?;
        verifier.update(&buf[..n])?;
        len -= n as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_labels_bind_to_iana_curves() {
        for (id, curve) in [
            (-7, Nid::X9_62_PRIME256V1),
            (-9, Nid::X9_62_PRIME256V1),
            (-51, Nid::SECP384R1),
            (-52, Nid::SECP521R1),
        ] {
            assert!(matches!(Algorithm::from_cose(id), Ok(Algorithm::Ec(c, _, _)) if c == curve));
        }
        assert!(Algorithm::from_cose(-47).is_err());
    }
}
