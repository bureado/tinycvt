# tinycvt

`tinycvt` verifies direct COSE_Sign1 signatures in a single Rust executable.
It streams the payload through a fixed-size buffer and uses OpenSSL for
signature and certificate path verification.

```sh
# Detached signature produced by CoseSignTool
tinycvt --signature app.cose --payload app --root root.cer \
  --signer-cn "Release Signing"

# Attached payload
tinycvt --signature app.cose --root roots.pem
```

`--root` takes one DER certificate or a PEM bundle. Only that file supplies
trust anchors; certificates embedded in the signature are not trusted on
their own. The optional `--signer-cn` requires an exact match to the trusted
leaf's common name. Without it, any signer that chains to the supplied roots
and is permitted to make digital signatures can verify. Exit status is `0`
on success and nonzero on failure.

Supported signatures are tagged or untagged COSE_Sign1 with definite-length
envelope fields, empty external AAD, an embedded `x5chain`, and a protected
`alg`. The supported algorithms are ECDSA on P-256/P-384/P-521, RSA-PSS, and
RSA PKCS#1 v1.5 with SHA-256/384/512. The leaf certificate must be bound by a
protected `x5chain` or a protected `x5t`. Headers are limited to a 64 KiB
prefix. Certificate validity is checked at the current time; there is no
network retrieval or revocation checking. Signing, external keys, and
indirect/hash-envelope verification are out of scope.

## Build and test

By default `tinycvt` links the system OpenSSL 3 libraries, which must also be
present at runtime. Building needs Rust, a C compiler, `pkg-config`, and the
OpenSSL development headers:

```sh
cargo test --locked
cargo build --locked --release
```

To bundle OpenSSL into the executable instead, enable the `vendored` feature.
This additionally needs `make` and Perl, and produces a larger binary with no
OpenSSL runtime dependency:

```sh
cargo build --locked --release --features vendored
```

For a fully static x86-64 Linux binary, combine `vendored` with a Rust
toolchain that has the `x86_64-unknown-linux-musl` target and a musl C
compiler (named `musl-gcc` here):

```sh
CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
cargo build --locked --release --features vendored \
  --target x86_64-unknown-linux-musl
```

The static binary is written to
`target/x86_64-unknown-linux-musl/release/tinycvt`. Trust roots are still
provided at invocation time.
