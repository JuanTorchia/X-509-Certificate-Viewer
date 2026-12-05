# Changelog

## 1.4.0 - 2026-12-05

### Added

- Full offline JKS and PKCS#12 management under **Tools | CertView | Create or Manage Keystore...**: create stores; import PEM/DER certificates, private keys/chains and PKCS#12 entries; export certificates, chains, explicitly confirmed unencrypted keys and password-protected PKCS#12 entries; rename/delete aliases; change store/entry passwords; convert JKS/PKCS#12/PEM; generate RSA/EC keys with a self-signed certificate or CSR; and compare entries.
- Transactional writes that require explicit replacement confirmation and create a unique sibling `.bak` before every overwrite.
- JCA-only implementation and interoperability tests for JKS/PKCS#12 round trips, password changes and `keytool`-readable output.
- Competitor research and the shared parity/safety contract in `docs/keystore-parity.md`.

### Privacy

- Keystore management is offline. Passwords remain in memory, are cleared where practical and are never logged. PasswordSafe remains separate and opt-in.
