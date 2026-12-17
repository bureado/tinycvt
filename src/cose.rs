use crate::crypto::Algorithm;
use anyhow::{bail, ensure, Context, Result};
use minicbor::{data::Type, Decoder, Encoder};
use std::collections::BTreeSet;

pub const MAX_PREFIX: usize = 64 * 1024;
pub const MAX_TRAILER: usize = 1024 + 9;
const MAX_HEADERS: u64 = 128;
const MAX_CERTS: u64 = 16;

const ALG: i64 = 1;
const CRIT: i64 = 2;
const X5CHAIN: i64 = 33;
const X5T: i64 = 34;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Label<'a> {
    Int(i128),
    Text(&'a str),
}

impl<'a> Label<'a> {
    fn read(d: &mut Decoder<'a>) -> Result<Self> {
        match d.datatype()? {
            Type::String => Ok(Self::Text(d.str()?)),
            _ => Ok(Self::Int(d.int()?.into())),
        }
    }
}

#[derive(Default)]
struct Headers<'a> {
    labels: BTreeSet<Label<'a>>,
    alg: Option<Algorithm>,
    crit: BTreeSet<Label<'a>>,
    chain: Option<Vec<&'a [u8]>>,
    thumbprint: Option<(i64, &'a [u8])>,
}

impl<'a> Headers<'a> {
    fn read(d: &mut Decoder<'a>, protected: bool) -> Result<Self> {
        let count = d.map()?.context("indefinite header map is unsupported")?;
        ensure!(count <= MAX_HEADERS, "too many COSE headers");
        let mut headers = Self::default();
        for _ in 0..count {
            let label = Label::read(d)?;
            ensure!(headers.labels.insert(label), "duplicate COSE header");
            let Label::Int(n) = label else {
                d.skip()?;
                continue;
            };
            match i64::try_from(n).ok() {
                Some(ALG) => {
                    ensure!(protected, "alg must be protected");
                    headers.alg = Some(Algorithm::from_cose(d.i64()?)?);
                }
                Some(CRIT) => {
                    ensure!(protected, "crit must be protected");
                    let count = d.array()?.context("crit must be a definite array")?;
                    ensure!((1..=MAX_HEADERS).contains(&count), "invalid crit length");
                    for _ in 0..count {
                        let label = Label::read(d)?;
                        ensure!(
                            matches!(label, Label::Int(1 | 33 | 34)),
                            "unsupported critical header"
                        );
                        ensure!(headers.crit.insert(label), "duplicate critical header");
                    }
                }
                Some(X5CHAIN) => {
                    headers.chain = Some(if d.datatype()? == Type::Bytes {
                        vec![d.bytes()?]
                    } else {
                        let count = d.array()?.context("x5chain must be a definite array")?;
                        ensure!((2..=MAX_CERTS).contains(&count), "invalid x5chain length");
                        (0..count)
                            .map(|_| d.bytes())
                            .collect::<Result<Vec<_>, _>>()?
                    });
                }
                Some(X5T) => {
                    ensure!(protected, "x5t must be protected");
                    ensure!(d.array()? == Some(2), "invalid x5t");
                    headers.thumbprint = Some((d.i64()?, d.bytes()?));
                }
                Some(258..=260) => bail!("indirect signatures are unsupported"),
                _ => d.skip()?,
            }
        }
        ensure!(
            headers.crit.is_subset(&headers.labels),
            "critical header missing from protected map"
        );
        Ok(headers)
    }
}

pub struct Envelope<'a> {
    protected: &'a [u8],
    pub alg: Algorithm,
    pub chain: Vec<&'a [u8]>,
    pub thumbprint: Option<(i64, &'a [u8])>,
    pub payload_len: Option<u64>,
    pub payload_offset: usize,
}

impl<'a> Envelope<'a> {
    pub fn parse(prefix: &'a [u8]) -> Result<Self> {
        let mut d = Decoder::new(prefix);
        if d.datatype()? == Type::Tag {
            ensure!(d.tag()?.as_u64() == 18, "expected COSE_Sign1 tag 18");
        }
        ensure!(d.array()? == Some(4), "expected four COSE_Sign1 elements");
        let protected = d.bytes()?;
        ensure!(!protected.is_empty(), "missing protected headers");
        let mut pd = Decoder::new(protected);
        let signed = Headers::read(&mut pd, true)?;
        ensure!(
            pd.position() == protected.len(),
            "trailing protected header bytes"
        );
        let unsigned = Headers::read(&mut d, false)?;
        ensure!(
            signed.labels.is_disjoint(&unsigned.labels),
            "duplicate header across protected and unprotected maps"
        );
        ensure!(
            signed.chain.is_some() || signed.thumbprint.is_some(),
            "the signing certificate is not bound to the signature"
        );
        let chain = signed.chain.or(unsigned.chain).context("missing x5chain")?;
        let alg = signed.alg.context("missing protected alg")?;
        let payload = &prefix[d.position()..];
        let (payload_len, head) = if payload.first() == Some(&0xf6) {
            (None, 1)
        } else {
            let (len, head) = byte_string_head(payload)?;
            (Some(len), head)
        };
        Ok(Self {
            protected,
            alg,
            chain,
            thumbprint: signed.thumbprint,
            payload_len,
            payload_offset: d.position() + head,
        })
    }

    pub fn sig_prefix(&self, len: u64) -> Vec<u8> {
        let mut e = Encoder::new(Vec::with_capacity(self.protected.len() + 32));
        e.array(4)
            .and_then(|e| e.str("Signature1"))
            .and_then(|e| e.bytes(self.protected))
            .and_then(|e| e.bytes(&[]))
            .expect("Vec writes cannot fail");
        let mut out = e.into_writer();
        let start = out.len();
        Encoder::new(&mut out)
            .u64(len)
            .expect("Vec writes cannot fail");
        out[start] |= 0x40; // The length uses the same CBOR encoding as an unsigned integer.
        out
    }
}

fn byte_string_head(input: &[u8]) -> Result<(u64, usize)> {
    let first = *input.first().context("missing payload")?;
    ensure!(first >> 5 == 2, "expected a byte string payload or null");
    let mut head = [0; 9];
    let size = input.len().min(head.len());
    head[..size].copy_from_slice(&input[..size]);
    head[0] &= 0x1f;
    let mut d = Decoder::new(&head[..size]);
    let len = d.u64().context("invalid definite payload length")?;
    Ok((len, d.position()))
}

pub fn signature(tail: &[u8]) -> Result<&[u8]> {
    ensure!(
        tail.len() <= MAX_TRAILER,
        "signature field exceeds size limit"
    );
    let mut d = Decoder::new(tail);
    let sig = d.bytes()?;
    ensure!(!sig.is_empty(), "empty signature");
    ensure!(d.position() == tail.len(), "trailing data after COSE_Sign1");
    Ok(sig)
}
