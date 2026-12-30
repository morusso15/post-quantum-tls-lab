# References

Accessed and checked on 2026-12-29.

- **RFC 10024**, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement
  Mechanisms for TLS 1.3*, IETF Proposed Standard, August 2026.
  <https://www.rfc-editor.org/rfc/rfc10024.html>
  Defines `X25519MLKEM768` (IANA TLS Supported Groups value 4588 / 0x11EC),
  combining ML-KEM-768 (FIPS 203) with X25519 ECDHE.
- **OpenSSL 3.5**, `SSL_CTX_set1_curves` / group selection and
  `SSL_get_negotiated_group` / `SSL_group_to_name`.
  <https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/> and
  <https://docs.openssl.org/3.5/man3/SSL_CTX_set1_groups_list/>
- **OpenSSL 3.5**, `SSL_CONF_cmd` configuration for TLS version and groups.
  <https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/>
- **NIST FIPS 203**, *Module-Lattice-Based Key-Encapsulation Mechanism
  Standard*, final August 2024.
  <https://csrc.nist.gov/pubs/fips/203/final>
- **NIST IR 8547**, *Transition to Post-Quantum Cryptography Standards*,
  final, published 27 October 2026 (replaces the November 2024 draft).
  <https://csrc.nist.gov/pubs/ir/8547/final>
  DOI: <https://doi.org/10.6028/NIST.IR.8547>
- **RFC 8446**, *The Transport Layer Security (TLS) Protocol Version 1.3*.
  <https://www.rfc-editor.org/rfc/rfc8446.html>
- **Go 1.27 `crypto/tls`**, `CurvePreferences`, `ConnectionState.CurveID`, and
  `X25519MLKEM768` (Go 1.24+ enables hybrid by default; explicit lists used
  here).
  <https://pkg.go.dev/crypto/tls>
- **rustls 0.23.49**, `CryptoProvider` key-exchange groups,
  `negotiated_key_exchange_group()`, and the `aws-lc-rs` provider.
  <https://docs.rs/rustls/0.23.49/rustls/>
- **aws-lc-rs 1.20.0**, Rust bindings for AWS-LC used by the rustls peer.
  <https://docs.rs/aws-lc-rs/1.20.0/aws_lc_rs/>
- **BoringSSL**, pinned commit
  `f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3`: `SSL_CTX_set1_group_ids`,
  `SSL_get_group_id`, `SSL_get_group_name`, and `X25519MLKEM768`
  (`SSL_GROUP_X25519_MLKEM768`).
  <https://boringssl.googlesource.com/boringssl/+/f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3>
  Build instructions: <https://github.com/google/boringssl/blob/f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3/BUILDING.md>
