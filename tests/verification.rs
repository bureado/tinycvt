use minicbor::Encoder;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::{hash, MessageDigest};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use openssl::x509::{
    extension::{BasicConstraints, KeyUsage},
    X509NameBuilder, X509,
};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("tinycvt-{}-{nonce}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, data: &[u8]) {
        fs::write(self.0.join(name), data).unwrap();
    }

    fn verify(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_tinycvt"))
            .current_dir(&self.0)
            .args(["--signature", "sig.cose", "--root", "root"])
            .args(args)
            .output()
            .unwrap()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cert(name: &str, issuer: Option<(&X509, &PKey<Private>)>) -> (X509, PKey<Private>) {
    let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_nid(Nid::COMMONNAME, name).unwrap();
    let subject = subject.build();
    let mut c = X509::builder().unwrap();
    c.set_version(2).unwrap();
    let serial = BigNum::from_u32(if issuer.is_some() { 2 } else { 1 }).unwrap();
    c.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    c.set_subject_name(&subject).unwrap();
    c.set_pubkey(&key).unwrap();
    c.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    c.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let mut usage = KeyUsage::new();
    let mut constraints = BasicConstraints::new();
    let signing_key = if let Some((ca, ca_key)) = issuer {
        c.set_issuer_name(ca.subject_name()).unwrap();
        usage.digital_signature();
        ca_key
    } else {
        c.set_issuer_name(&subject).unwrap();
        usage.key_cert_sign();
        constraints.ca();
        &key
    };
    c.append_extension(usage.critical().build().unwrap())
        .unwrap();
    c.append_extension(constraints.critical().build().unwrap())
        .unwrap();
    c.sign(signing_key, MessageDigest::sha384()).unwrap();
    (c.build(), key)
}

#[derive(Clone, Copy)]
enum Binding {
    ProtectedChain,
    Thumbprint,
    WrongThumbprint,
    DuplicateAlg,
    UnknownCritical,
}

fn sign(
    payload: &[u8],
    leaf: &X509,
    key: &PKey<Private>,
    attached: bool,
    binding: Binding,
) -> Vec<u8> {
    let der = leaf.to_der().unwrap();
    let mut protected = Encoder::new(Vec::new());
    protected.map(2).unwrap().i32(1).unwrap().i32(-35).unwrap();
    match binding {
        Binding::Thumbprint | Binding::WrongThumbprint => {
            let mut digest = hash(MessageDigest::sha256(), &der).unwrap().to_vec();
            if matches!(binding, Binding::WrongThumbprint) {
                digest[0] ^= 1;
            }
            protected
                .i32(34)
                .unwrap()
                .array(2)
                .unwrap()
                .i32(-16)
                .unwrap()
                .bytes(&digest)
                .unwrap();
        }
        Binding::UnknownCritical => {
            protected
                .i32(2)
                .unwrap()
                .array(1)
                .unwrap()
                .i32(250)
                .unwrap();
        }
        _ => {
            protected.i32(33).unwrap().bytes(&der).unwrap();
        }
    }
    let protected = protected.into_writer();
    let mut structure = Encoder::new(Vec::new());
    structure
        .array(4)
        .unwrap()
        .str("Signature1")
        .unwrap()
        .bytes(&protected)
        .unwrap()
        .bytes(&[])
        .unwrap()
        .bytes(payload)
        .unwrap();
    let mut signer = Signer::new(MessageDigest::sha384(), key).unwrap();
    signer.update(&structure.into_writer()).unwrap();
    let sig = EcdsaSig::from_der(&signer.sign_to_vec().unwrap()).unwrap();
    let raw = [
        sig.r().to_vec_padded(48).unwrap(),
        sig.s().to_vec_padded(48).unwrap(),
    ]
    .concat();
    let mut cose = Encoder::new(Vec::new());
    if attached {
        cose.tag(minicbor::data::Tag::new(18)).unwrap();
    }
    cose.array(4).unwrap().bytes(&protected).unwrap();
    match binding {
        Binding::Thumbprint | Binding::WrongThumbprint => {
            cose.map(1).unwrap().i32(33).unwrap().bytes(&der).unwrap();
        }
        Binding::DuplicateAlg => {
            cose.map(1).unwrap().i32(1).unwrap().i32(-35).unwrap();
        }
        _ => {
            cose.map(0).unwrap();
        }
    }
    if attached {
        cose.bytes(payload).unwrap();
    } else {
        cose.null().unwrap();
    }
    cose.bytes(&raw).unwrap();
    cose.into_writer()
}

fn success(out: Output) {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn failure(out: Output, reason: &str) {
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(reason), "{stderr}");
    assert!(out.stdout.is_empty());
}

#[test]
fn verifies_attached_and_detached_payloads_and_enforces_trust() {
    let dir = Workspace::new();
    let (ca, ca_key) = cert("trusted", None);
    let (leaf, key) = cert("signer", Some((&ca, &ca_key)));
    let payload = vec![0x5a; 131_073];
    dir.write("root", &ca.to_pem().unwrap());
    dir.write("payload", &payload);
    dir.write(
        "sig.cose",
        &sign(&payload, &leaf, &key, false, Binding::ProtectedChain),
    );
    success(dir.verify(&["--payload", "payload", "--signer-cn", "signer"]));
    failure(
        dir.verify(&["--payload", "payload", "--signer-cn", "wrong"]),
        "common name",
    );
    failure(dir.verify(&[]), "detached signatures require");
    let mut changed = payload.clone();
    changed[65_536] ^= 1;
    dir.write("payload", &changed);
    failure(
        dir.verify(&["--payload", "payload"]),
        "signature does not match",
    );

    let attached = sign(&payload, &leaf, &key, true, Binding::ProtectedChain);
    dir.write("sig.cose", &attached);
    dir.write("root", &ca.to_der().unwrap());
    success(dir.verify(&[]));
    failure(
        dir.verify(&["--payload", "payload"]),
        "attached signatures forbid",
    );
    dir.write("sig.cose", &[attached.as_slice(), &[0]].concat());
    failure(dir.verify(&[]), "trailing data");
    dir.write("sig.cose", &attached[..attached.len() - 1]);
    failure(dir.verify(&[]), "invalid COSE_Sign1 signature field");

    dir.write("sig.cose", &attached);
    dir.write("root", &cert("unrelated", None).0.to_pem().unwrap());
    failure(dir.verify(&[]), "untrusted certificate chain");
}

#[test]
fn enforces_protected_metadata_and_binds_an_unprotected_chain() {
    let dir = Workspace::new();
    let (ca, ca_key) = cert("trusted", None);
    let (leaf, key) = cert("signer", Some((&ca, &ca_key)));
    dir.write("root", &ca.to_pem().unwrap());
    dir.write(
        "sig.cose",
        &sign(&[], &leaf, &key, true, Binding::Thumbprint),
    );
    success(dir.verify(&[]));
    for (binding, reason) in [
        (Binding::WrongThumbprint, "x5t does not match"),
        (Binding::DuplicateAlg, "alg must be protected"),
        (Binding::UnknownCritical, "unsupported critical header"),
    ] {
        dir.write("sig.cose", &sign(&[], &leaf, &key, true, binding));
        failure(dir.verify(&[]), reason);
    }
}
