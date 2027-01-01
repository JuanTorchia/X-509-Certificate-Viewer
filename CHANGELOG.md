# Changelog

## Unreleased

### Changed

- The P-256 CA finding adds that Windows stops trusting ECDSA P-256 roots on
  2027-02-23, as Microsoft announced on 2026-12-04
  (https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md),
  and is an error from that date when the CA is the root. It also names
  Microsoft Edge, which rejects P-256 CAs from 2027-03-15 like Chrome 164.
- **Settings | Tools | CertView X.509 | Certificate Radar** now names the
  expiry warning threshold explicitly. It accepts 1–3650 days (30 by default),
  including common 60- and 90-day change windows. Applying a new value
  refreshes an existing Radar report, and persisted values outside the range
  are safely clamped without changing other settings.
- The rating notification can appear after three days of use over at least one
  week, instead of five days over two weeks. It still appears at most twice and
  never in the first session, and Later still waits 30 days. Anyone who already
  chose Rate, Star on GitHub or Don't ask again is not asked again.

### Fixed

- Subject and Issuer show every attribute as text. Attributes such as
  serialNumber, emailAddress, organizationIdentifier, givenName or title
  appeared as `2.5.4.5=#1310435549542032303132...` in the viewer, requests, CRL
  issuers, Compare Certificates, Remote Hosts Radar and the embedded
  certificate hover. They now read `serialNumber=CUIT 20123456789`. An attribute
  type CertView does not know keeps its OID, with a readable value. A certificate
  whose common name shares an RDN with another attribute, such as
  `CN=Name+serialNumber=1`, is titled with the common name instead of the whole
  subject.
- Subject alternative names show every entry in readable form. A smart card UPN
  or other `otherName` appeared as `[B@1a2b3c`, and a certificate request left
  out the `otherName` and registered ID. They now read `otherName: UPN
  (1.3.6.1.4.1.311.20.2.3): user@corp.example`, `DirName: CN=Name,O=Example` and
  `RID: 1.2.3.4`. A value CertView cannot decode is shown as DER.
- The JDK `cacerts` and `.truststore` and `.keystore` files open in the viewer,
  as JKS, JCEKS or PKCS#12 according to their content. Convert to PEM, Compare
  Certificates and Certificate Radar read them too. CertView did not recognise
  them.

- **Check Revocation** gets OCSP answers from DigiCert, Amazon, GoDaddy,
  Microsoft and Sectigo. They reject or ignore the SHA-256 certificate ID that
  CertView sent, so the check depended on the CRL. Requests now use a SHA-1
  certificate ID and are repeated with SHA-256 when a responder rejects it.
  GoDaddy certificates are no longer reported as unknown: its servers answered
  404 to the HTTP/2 upgrade that CertView requested, for OCSP and for the CRL.

- A keystore without certificates opens with its password. For a PKCS#12 made
  with `openssl pkcs12 -export -nokeys`, one that holds only secret keys, or an
  empty JKS, CertView reported "Wrong password or invalid Keystore" and forgot
  the remembered password. It now says that Java finds no certificates in the
  file and how to create a PKCS#12 truststore that Java reads. Certificate Radar
  no longer reports these files as password protected when their password is
  remembered.

- **Generate Self-Signed Certificate** and the keystore manager's certificate
  and CSR generation write IP addresses as IP entries in the Subject
  Alternative Name. They were written as DNS names, so clients connecting to
  `https://127.0.0.1` rejected the certificate. IPv6 addresses are accepted
  too, and a mistyped address such as `10.0.0.256` is rejected.

- The keystore manager keeps the permissions, owner and symbolic link of a file
  it rewrites. A keystore shared with a group (`640`) became readable only by
  its owner, so a service could no longer open it, and a symbolic link was
  replaced by a regular file while the keystore it pointed to kept the old
  password. The `.p12` from **Generate Self-Signed Certificate** is created
  readable only by its owner (`600`) instead of by every user of the machine.

- A `.pem` file without a certificate no longer opens in the viewer with
  "Unsupported file format or invalid certificate". Private keys (certbot's
  `privkey.pem`), DH parameters (`dhparam.pem`) and OpenSSH keys saved as
  `.pem` open in the text editor. `.pem`, `.crt`, `.cer`, `.cert`, `.csr` and
  `.req` files open in the viewer when they hold a certificate, PKCS#7 bundle,
  signing request or CRL.
- Importing a private key into a keystore checks that it belongs to the
  certificate. Only the algorithm was compared, so an RSA key could be stored
  with another RSA certificate and the server failed later, during the TLS
  handshake.

- PEM files saved as UTF-16 with a byte order mark, which is what `>` writes in
  Windows PowerShell 5.1, open in the viewer. Certificate Radar and the bundle
  review read them too.
- cert-manager 1.22 `Certificate` resources with `algorithm: MLDSA` are no
  longer reported as unsupported. The bundled schema is generated from the
  v1.22.0 CRDs, and an ML-DSA `size` other than 44, 65 or 87 is reported.
- A `Certificate` that repeats a name in `dnsNames` gets a warning. The
  cert-manager 1.22 webhook rejects it.
- A CA `Issuer` whose Secret is created by a `Certificate` in the project is no
  longer reported as missing its signing Secret.
- Remote Hosts Radar shows `untrusted` when a server sends a complete chain that
  ends in a root neither the JDK nor the IDE trusts, such as a private CA. It
  showed `OK`.

- A file with unrelated certificates, such as a CA bundle, no longer looks like
  one chain. The viewer joins two cards with an arrow only when the second
  certificate signed the first. **Issuer Certificate** is used only for a
  certificate that signed another one in the file, and unrelated certificates
  are titled **Certificate**.

### Documentation

- The Marketplace description and screenshots show how a PEM chain opens: one
  card per certificate.
- Document the Monday stable-release limit, the same-commit 72-hour promotion
  window, the opt-in EAP role, and the repository evidence used to review a
  candidate.

## 1.9.9 - 2026-12-21

### Fixed

- CertView no longer requires the Terminal plugin. With Terminal disabled the
  plugin loads normally and Local Development CA copies the trust store
  command to the clipboard instead of running it. The experimental Terminal
  API is now used only by an optional module loaded when Terminal is enabled.

## 1.9.8 - 2026-12-20

### Fixed

- CRLs up to 20 MiB open in the viewer. Certificate files keep the 1 MiB limit,
  which rejected about 2% of the CRLs listed in CCADB; DigiCert Global G2 TLS
  RSA SHA256 2020 CA1 publishes 9.9 MB with 262,000 entries, which now opens in
  under a second.

## 1.9.7 - 2026-12-19

### Added

- Chrome P-256 CA distrust. The Chrome Root Program announced on 2026-12-04
  (https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) that from
  2027-03-15 (Chrome 164) Chrome rejects certificates chaining to a Chrome Root
  Store root "if any CA certificate in the chain has an ECDSA P-256 (secp256r1)
  key", roots and subordinate CAs alike, including certificates already issued;
  leaf keys are not affected. The viewer (banner), Certificate Radar and Remote
  Hosts Radar now flag such CA certificates, for example Google Trust Services
  WE1 on `www.cloudflare.com`: a warning until 2027-03-15, an error after it.
  Only chains that reach a root of the JDK `cacerts` are checked, so private
  PKIs are never reported.
- Gutter icon on certificates embedded in other files: PEM blocks, Kubernetes
  Secret and Helm `tls.crt`/`ca.crt`/`caBundle` values, kubeconfig
  `certificate-authority-data`/`client-certificate-data`, Traefik `acme.json`
  `certificate`, SAML `<ds:X509Certificate>` and JWKS `x5c`. The tooltip
  summarises them and a click opens them in the viewer. Private keys are never
  decoded.
- **Inspect Selection as Certificate** in the editor context menu decodes the
  selected PEM, base64 DER or base64 PEM and opens it in the viewer.

## 1.9.6 - 2026-12-18

### Fixed

- PEM files labelled `-----BEGIN CMS-----` (RFC 7468, written by
  `openssl cms -outform PEM`) open as PKCS#7 certificate bundles.
- `-----BEGIN PKCS #7 SIGNED DATA-----` blocks open too: the `#` in the label
  kept the PEM block from being read, so the file showed nothing.

## 1.9.5 - 2026-12-17

### Changed

- The JetBrains Marketplace name is now CertView Certificate Keystore and the
  description opens with what the plugin is, so it shows up for searches such
  as "certificate" and "keystore". The plugin ID and features are unchanged.

## 1.9.4 - 2026-12-17

### Fixed

- Internationalized host names such as `bücher.de` work in Fetch Certificate
  Chain and in `certview-hosts.yaml` instead of being rejected as invalid.
  Names are sent as punycode for DNS, SNI and proxies and compared that way
  with the certificate's SAN entries, while the dialog and reports keep the
  Unicode name. Names with `ß`, `ς` or zero-width joiners have to be entered
  in their `xn--` form, because the Java runtime would convert them to a
  different domain.
- The SC-081 lifetime check counts `notAfter` as part of the validity period,
  as CA/B Forum Baseline Requirements 1.6.1 and 6.3.2 define it. A certificate
  that exceeds the 200, 100 or 47 day maximum by one second is now reported.

## 1.9.3 - 2026-12-13

### Fixed

- `BEGIN TRUSTED CERTIFICATE` PEM blocks (`openssl x509 -addtrust`, RHEL's
  `ca-bundle.trust.crt`) open in the viewer. The trust settings OpenSSL
  appends after the certificate made the whole block unreadable; CertView now
  reads the certificate and ignores them.
- The PEM bundle review checks up to 1,000 certificates instead of the first
  100, so system trust bundles such as `/etc/ssl/certs/ca-certificates.crt`
  are reviewed in full.

### Tests

- Brainpool, RSA-PSS, Ed25519 and Ed448 certificates in one chain, a 150
  certificate bundle, an unreadable certificate between readable ones, UTF-8
  names with several CNs and a negative serial number.

## 1.9.2 - 2026-12-13

### Added

- Help | CertView X.509: Star on GitHub / Report Issue opens the repository,
  the issue tracker or GitHub Discussions.
- The rating notification also offers Star on GitHub. It keeps the same
  timing (at most twice, after five days of use over two weeks, never in the
  first session) and the Later and Don't ask again choices.

## 1.9.1 - 2026-12-13

### Fixed

- PKCS#12 stores protected with an RFC 9579 PBMAC1 MAC (OpenSSL 3.4+
  `-pbmac1_pbkdf2`, `keytool` with `keystore.pkcs12.macAlgorithm` set to
  PBMAC1, and the JDK 28 default) open with the right password instead of
  reporting "Wrong password" on IDE runtimes older than JDK 26. The MAC is
  verified before the store is decrypted, and a PBMAC1 key shorter than the
  HMAC output is refused. A MAC that cannot be verified is reported as an
  unsupported MAC, not as a wrong password, and the store details name the
  PBMAC1 algorithms.

## 1.9.0 - 2026-12-11

### Added

- Name ML-DSA-44/65/87 (2.16.840.1.101.3.4.3.17-19) and the twelve SLH-DSA
  parameter sets (2.16.840.1.101.3.4.3.20-31) for signatures and public keys in
  certificates, CSRs, CRLs and the ASN.1 view. Requests signed with an
  algorithm the IDE runtime cannot verify show "Signature Not Checked" instead
  of "Bad Signature".
- Certificate Radar notes public TLS certificates that assert both serverAuth
  and clientAuth. Chrome Root Program Policy 1.8 §1.3.2 requires subscriber
  certificates issued on or after 2027-03-15 to assert only serverAuth: the
  finding is informational before that date and a warning after it, and can be
  turned off in Settings.

### Fixed

- Check Revocation falls back to the CRL distribution point when the OCSP
  responder fails, times out or answers unknown, and the result names the
  method that answered.
- The "expiring soon" threshold is capped at a third of the certificate
  lifetime, so freshly issued 6-day certificates are no longer always
  expiring. Short-lived certificates without OCSP or CRL are reported as exempt
  under the CA/B Forum Baseline Requirements instead of a bare unknown.

## 1.8.4 - 2026-12-09

### Fixed

- Disable the JCEF process sandbox only inside disposable IntelliJ UI test
  processes so GitHub-hosted runners with restricted unprivileged namespaces
  can render the certificate viewer instead of suspending the embedded browser.

## 1.8.3 - 2026-12-09

### Fixed

- Stabilize the release UI smoke test by activating one matching toggle per
  retry instead of opening and immediately closing duplicate controls.
- Retain IDE logs, screenshots, UI hierarchy, and test reports when release
  candidate validation fails before publication.

## 1.8.2 - 2026-12-09

### Documentation

- Add an install-channel matrix, settings reference, compatibility table, FAQ,
  and feature-linked examples to the project README.
- Add safe PEM, cert-manager, Remote Hosts Radar, and keystore examples that CI
  validates against the documented diagnostics.
- Add the Contributor Covenant, a question issue form routed to Discussions,
  and complete bug-report environment and sample fields.
- Align Marketplace support/install links and add approval-ready external
  diffusion drafts without publishing them.

## 1.8.1 - 2026-12-09

### Fixed

- Replace deprecated IntelliJ dialog, terminal, and trust-manager APIs while preserving the existing user flows.
- Open valid certificates that encode explicit elliptic-curve parameters by using a bounded Bouncy Castle fallback when the JDK parser rejects them.
- Inspect BER-encoded PKCS#12 containers without rejecting their valid indefinite-length encoding.
- Verify compatibility across IntelliJ IDEA 2026.1, 2026.2, and 2026.3 with an open-ended `since-build=261` descriptor.

### Tests

- Run 124 pinned public certificate, PKCS#7, CRL, CSR, PKCS#12, JKS, Kubernetes, and cert-manager files through the parser and linter in CI, including a greater-than-5,000-line performance regression.

## 1.8.0 - 2026-12-09

### Added

- Show the CA/B Forum SC-081 public TLS lifetime schedule (398, 200, 100 and 47 days), a conservative renew-before date, and Radar/cert-manager warnings when certificates exceed a limit or need renewal automation.
- Open legacy PKCS#12 files that use RC2-40, 3DES or a SHA-1 MAC, show their PBE/MAC algorithms, and explain OpenSSL 3 `unsupported` errors with safe `-legacy` migration commands.
- Check a certificate chain's revocation status only on explicit request: authenticated OCSP is preferred when AIA advertises it, otherwise a signed CRL is used. Checks have seven-second timeouts, bounded responses and a short-lived cache, and appear in both the viewer and Certificate Radar.

### Notes

- Let's Encrypt removed OCSP URLs and shut down its responders in 2025, so CertView uses its CRL distribution points instead.
- Revocation status is point-in-time evidence, not complete certificate path validation.

## 1.7.0 - 2026-12-08

### Added

- **Tools | CertView | Scan Hosts** reads a commented `certview-hosts.yaml` workspace manifest with `host:port` entries and optional SNI and labels, then opens the **Remote Hosts Radar** table.
- Urgency-sorted host results show subject, issuer, days to expiry, and expired, expires-within-30-days, hostname-mismatch, incomplete-chain, self-signed, and weak-key statuses.
- Editor diagnostics flag malformed manifests before a scan. Direct scans use a 10-second handshake timeout and at most four connections in parallel; no proxy negotiation or application data is sent.
- An opt-in startup scan is available in Settings | Tools | CertView X.509 and is disabled by default because it creates outbound connections.

## 1.6.0 - 2026-12-07

### Added

- Recognize `cert-manager.io/v1` Certificate, Issuer, ClusterIssuer, and CertificateRequest resources in YAML and Helm. Hover previews the requested SANs, validity, key, rotation policy, and issuer; CertificateRequest remains read-only.
- Completion, validation, and field documentation from a bundled schema generated reproducibly from the official cert-manager v1.21.3 CRDs, with source URLs and SHA-256 input hashes recorded in the catalog.
- Project diagnostics for missing Issuer/ClusterIssuer and CA Secret references; empty or Ingress/Gateway-mismatched certificate names; invalid renewal windows; weak or unsupported keys; explicit private-key reuse; and conservative ACME HTTP-01/DNS-01 solver errors.

### Notes

- ACME, CA, and SelfSigned issuers receive semantic validation. Other issuer types receive schema completion and hover only. Dynamic Helm references do not produce missing-reference warnings.

## 1.5.0 - 2026-12-06

### Added

- **Tools | CertView | Local Development CA...** creates a clearly named per-user/per-host CA in the IDE configuration directory, with its RSA-3072 private key encrypted inside a password-protected PKCS#12 file.
- Issue EC P-256 development certificates for `localhost`, multiple DNS names, wildcards, IPv4 and IPv6 SANs. Leaf validity is configurable up to 825 days; each issue exports a PEM key, PEM certificate, password-protected PKCS#12 and JKS without overwriting files. The UI explicitly warns that the mkcert-style PEM key is unencrypted.
- Explicit CA trust management for Linux (`update-ca-certificates` or `update-ca-trust`), macOS (`security`), Windows (`certutil`) and the current IDE/JDK `cacerts`. CertView always displays the exact install or uninstall command and requires confirmation before executing it.
- OpenSSL and keytool interoperability tests validate issued chains and every export format.

### Security

- CA private keys are encrypted at rest, passwords are not persisted or logged, private files use owner-only permissions where supported, and trust stores are never changed silently. Unencrypted PEM leaf-key export requires an explicit warning confirmation.

## 1.4.0 - 2026-12-05

### Added

- Full offline JKS and PKCS#12 management under **Tools | CertView | Create or Manage Keystore...**: create stores; import PEM/DER certificates, private keys/chains and PKCS#12 entries; export certificates, chains, explicitly confirmed unencrypted keys and password-protected PKCS#12 entries; rename/delete aliases; change store/entry passwords; convert JKS/PKCS#12/PEM; generate RSA/EC keys with a self-signed certificate or CSR; and compare entries.
- Transactional writes that require explicit replacement confirmation and create a unique sibling `.bak` before every overwrite.
- JCA-only implementation and interoperability tests for JKS/PKCS#12 round trips, password changes and `keytool`-readable output.
- Competitor research and the shared parity/safety contract in `docs/keystore-parity.md`.

### Privacy

- Keystore management is offline. Passwords remain in memory, are cleared where practical and are never logged. PasswordSafe remains separate and opt-in.
