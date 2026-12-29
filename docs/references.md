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
