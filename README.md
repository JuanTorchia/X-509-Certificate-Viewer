# CertView X.509

[![JetBrains Plugin](https://img.shields.io/jetbrains/plugin/v/30727?style=flat-square&logo=jetbrains&label=JetBrains%20Marketplace)](https://plugins.jetbrains.com/plugin/30727-x-509-certificate-viewer)
[![JetBrains Downloads](https://img.shields.io/jetbrains/plugin/d/30727?style=flat-square&logo=jetbrains&label=downloads)](https://plugins.jetbrains.com/plugin/30727-x-509-certificate-viewer)
[![Build](https://img.shields.io/github/actions/workflow/status/JuanTorchia/X-509-Certificate-Viewer/intellij-build.yml?branch=main&style=flat-square&label=build)](https://github.com/JuanTorchia/X-509-Certificate-Viewer/actions/workflows/intellij-build.yml)
[![Security & Quality](https://img.shields.io/github/actions/workflow/status/JuanTorchia/X-509-Certificate-Viewer/security-quality.yml?branch=main&style=flat-square&label=security)](https://github.com/JuanTorchia/X-509-Certificate-Viewer/actions/workflows/security-quality.yml)
[![UI Integration](https://img.shields.io/github/actions/workflow/status/JuanTorchia/X-509-Certificate-Viewer/ui-integration.yml?branch=main&style=flat-square&label=ui%20integration)](https://github.com/JuanTorchia/X-509-Certificate-Viewer/actions/workflows/ui-integration.yml)
[![GitHub stars](https://img.shields.io/github/stars/JuanTorchia/X-509-Certificate-Viewer?style=flat-square&logo=github&label=Star%20on%20GitHub)](https://github.com/JuanTorchia/X-509-Certificate-Viewer)
[![License](https://img.shields.io/github/license/JuanTorchia/X-509-Certificate-Viewer?style=flat-square)](LICENSE)

Inspect certificates, certificate requests, revocation lists, PEM chains, and
Java keystores inside JetBrains IDEs without switching to OpenSSL or keytool.

[Install from JetBrains Marketplace](https://plugins.jetbrains.com/plugin/30727-x-509-certificate-viewer)
· [VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=gmm.certview)
· [Open VSX](https://open-vsx.org/extension/gmm/certview)
· [Product page](https://gmmhub.net/products/certview-jetbrains)
· [Star on GitHub](https://github.com/JuanTorchia/X-509-Certificate-Viewer)
· [Report an issue](https://github.com/JuanTorchia/X-509-Certificate-Viewer/issues)
· [Contribute](CONTRIBUTING.md)
· [Wiki](https://github.com/JuanTorchia/X-509-Certificate-Viewer/wiki)
· [Roadmap discussion](https://github.com/JuanTorchia/X-509-Certificate-Viewer/discussions/24)
· [juanchi.dev](https://juanchi.dev/en)

![CertView X.509 opening certificates and keystores](docs/assets/marketplace/certview-demo.gif)

## Install

| IDE family | Channel | Link |
| --- | --- | --- |
| IntelliJ IDEA and compatible JetBrains IDEs | JetBrains Marketplace | [Install CertView Certificate Keystore](https://plugins.jetbrains.com/plugin/30727-x-509-certificate-viewer) |
| VS Code | Visual Studio Marketplace | [Install the sibling CertView extension](https://marketplace.visualstudio.com/items?itemName=gmm.certview) |
| VSCodium, Cursor, Windsurf, Gitpod and other Open VSX clients | Open VSX Registry | [Install the sibling CertView extension](https://open-vsx.org/extension/gmm/certview) |
| Any supported IDE | GMM Hub product guide | [Compare editions and installation channels](https://gmmhub.net/products/certview-jetbrains) |

The JetBrains plugin requires IntelliJ Platform build 261 (2026.1) or newer.
The sibling VS Code extension requires VS Code 1.85 or newer.

### Early Access channel

Maintainers can publish meaningful improvements that need broader testing to
the official JetBrains Marketplace `eap` channel. EAP builds use versions such
as `1.9.10-eap.1`; they never replace the stable listing for users who have not
opted in.

To receive EAP builds in a JetBrains IDE:

1. Open **Settings | Plugins**, select the gear icon, then **Manage Plugin
   Repositories**.
2. Add `https://plugins.jetbrains.com/plugins/eap/30727`.
3. Install or update **CertView Certificate Keystore** from the Plugins page.

Published EAP builds have passed the repository build, tests, UI sandbox
validation, and Plugin Verifier matrix used by a release candidate, but they
may contain unfinished changes. Remove the custom repository to stop receiving
future EAP updates. To return immediately to an older stable version, remove
the EAP build and reinstall CertView from the normal Marketplace repository.

## Release process and evidence

Improvements accumulate on `main`; merging does not publish a plugin update.
Stable releases are scheduled for Mondays, at most once per week. A specific
`main` commit is eligible only after the same code has completed at least 72
continuous hours with green required CI and no known regression. Selecting a
later commit restarts that window. Only a CVE remediation or critical crash fix
may bypass the schedule or observation window, and the exception must be
recorded in the release notes.

The opt-in `eap` channel is available for meaningful improvements that benefit
from user testing before stable promotion. See the
[release policy](docs/RELEASE_POLICY.md) for the gate and reproducible commands,
and the [build](.github/workflows/intellij-build.yml),
[security and quality](.github/workflows/security-quality.yml), and
[UI integration](.github/workflows/ui-integration.yml) workflows for the checks
that produce evidence. Published history is visible in the
[changelog](CHANGELOG.md) and [GitHub Releases](https://github.com/JuanTorchia/X-509-Certificate-Viewer/releases).
Contributors can also review [testing guidance](CONTRIBUTING.md) and the
[private vulnerability reporting policy](SECURITY.md).

## Why This Exists

Certificate-heavy Java projects often force developers to leave the IDE for
terminal glue: `openssl`, `keytool`, temporary dumps, copied passwords, and
half-remembered commands. CertView X.509 keeps the inspection loop
inside JetBrains IDEs while staying explicit about what it does and does not do.

Use it when you need to quickly inspect:

- local PEM, DER, CRT, and CER certificate files
- PKCS#12 keystores used by Java services and integrations
- JKS and JCEKS keystores in legacy or enterprise Java systems
- subject and issuer with every attribute as text (including serialNumber,
  emailAddress, DC, UID and organizationIdentifier), serial number, validity
  dates, and common certificate data
- CA/B Forum SC-081 lifetime limits, renewal planning, and opt-in revocation status
- certificate files during secure backend, PKI, identity, and signing work

This is a local inspection and keystore-management tool. Its SC-081 and
point-in-time revocation results are advisory; they do not replace certificate
path validation, WebPKI policy review, or organizational PKI decisions.

## Marketplace

The plugin is published on JetBrains Marketplace:

| Product | What it does | Live signal |
| --- | --- | --- |
| [CertView Certificate Keystore](https://plugins.jetbrains.com/plugin/30727-x-509-certificate-viewer) | Inspect X.509 certificates and Java keystores inside IntelliJ-based IDEs. | ![version](https://img.shields.io/jetbrains/plugin/v/30727?style=flat-square&logo=jetbrains&label=version) ![downloads](https://img.shields.io/jetbrains/plugin/d/30727?style=flat-square&logo=jetbrains&label=downloads) |

Product page, guides and the VS Code edition:
[gmmhub.net/products/certview-jetbrains](https://gmmhub.net/products/certview-jetbrains).
Using VS Code instead? See
[CertView for VS Code](https://gmmhub.net/products/certview-vscode).

## Screenshots

A PEM certificate opened in the CertView X.509 editor tab:

![PEM certificate in the CertView X.509 editor](docs/assets/marketplace/certificate-viewer.png)

A PEM file with a leaf, an intermediate and a root, each in its own card:

![PEM chain in the CertView X.509 editor](docs/assets/marketplace/pem-chain-viewer.png)

A password-protected PKCS#12 keystore showing the leaf and issuer certificates:

![PKCS#12 keystore in the CertView X.509 editor](docs/assets/marketplace/pkcs12-keystore-viewer.png)

All images are generated from throwaway demo certificates and keystores (see
[Marketplace Screenshots](docs/MARKETPLACE_SCREENSHOTS.md)), never from real
customer material or a maintainer's personal IDE.

## Supported Formats

Current IntelliJ file associations:

| Extension | Format |
| --- | --- |
| `.pem` | PEM certificate |
| `.crt`, `.cer`, `.cert` | PEM or DER certificate |
| `.der` | DER certificate |
| `.p7b`, `.p7c` | PKCS#7 certificate bundle (PEM or DER) |
| `.csr`, `.req` | PKCS#10 certificate signing request |
| `.crl` | Certificate revocation list (PEM or DER) |
| `.p12`, `.pfx` | PKCS#12 keystore |
| `.jks`, `.jceks` | Java keystore |
| `cacerts`, `.truststore`, `.keystore` | Java keystore; JKS, JCEKS or PKCS#12 by content. The default password of a JDK `cacerts` is `changeit`; recent JDKs ship it without one |

`.pem`, `.crt`, `.cer`, `.cert`, `.csr` and `.req` files are text files: they
open in the certificate viewer with a **Text** tab next to it, so you can edit
them and Find in Files searches their content. The viewer re-reads unsaved
edits when you switch back to it. One of these files without a certificate,
PKCS#7 bundle, signing request or CRL, such as `privkey.pem`, `dhparam.pem` or
an OpenSSH key saved as `.pem`, opens only in the text editor. DER, PKCS#7, CRL and keystore files open in
the viewer only.

**Opened by content.** A `.txt` or `.key` file, or a file without extension,
whose bytes hold a PEM certificate, PKCS#7 bundle, signing request or CRL (or a
DER one) opens in the viewer too, next to its Text tab. A private key or plain
text stays in the text editor.

Every file shows a **validity banner** at the top: expired, not yet valid,
expiring within the configured warning threshold (30 days by default), or
valid with the earliest expiry date. Each
certificate card lists subject, issuer, serial, Not Before/Not After, public
key algorithm and size, signature algorithm, SHA-256 and SHA-1 fingerprints and
the common extensions, and **Show ASN.1 structure** opens the full DER tree.
Signing requests show their subject, key, SANs and whether the signature
verifies; CRLs show issuer, update dates and the revoked serials.

For probable public TLS leaf certificates, the viewer compares validity with
the CA/B Forum SC-081 maximum: 398 days before 15 March 2026, 200 days from
that date, 100 days from 15 March 2027, and 47 days from 15 March 2029. It also
shows a conservative **Renew Before** date so shorter lifetimes can be automated.

PKCS#12 files show their encryption and MAC algorithms. Legacy stores using
RC2-40, 3DES or a SHA-1 MAC still open when the JDK supports them; the viewer
explains OpenSSL 3 `unsupported` errors and provides explicit `openssl pkcs12
-legacy` export and modern AES/SHA-256 re-encode commands.

Keystore passwords: tick **Remember password** in the password dialog to keep
it in the IDE password safe (Settings | Appearance & Behavior | System Settings
| Passwords decides where that is). Nothing is stored unless you tick it. A
remembered password that no longer opens the keystore is dropped, and the
viewer offers **Forget password**.

Input size limits:

| Input type | Maximum size |
| --- | --- |
| PEM, DER, CRT, CER, P7B and CSR files | 1 MiB |
| CRL files (`.crl`) | 20 MiB |
| PKCS#12, JKS, JCEKS keystores | 10 MiB |

Oversized files are refused before parsing to keep the IDE responsive.

## Remote Hosts Radar

Put the TLS endpoints a workspace depends on in `certview-hosts.yaml` and run
**Tools | CertView | Scan Hosts**. Comments, shorthand `host:port` entries, and
object entries with optional SNI and labels are supported:

```yaml
# Production endpoints
hosts:
  - api.example.com:443
  - host: 10.0.0.12
    port: 8443
    sni: internal-api.example.com
    label: Internal API
```

The **Remote Hosts Radar** table is sorted by urgency and shows host, subject,
issuer, days to expiry, and status. It flags expired and soon-expiring leaf
certificates, hostname mismatches, incomplete chains, chains that end in a root
neither the JDK nor the IDE trusts (`untrusted`), Chrome P-256 CA
distrust (see Certificate Radar), self-signed leaves, and weak keys. The editor reports malformed manifest entries before scanning.

Each scan is limited to four parallel connections and a 10-second timeout per
host. CertView connects directly and sends only the TLS handshake: no HTTP,
proxy negotiation, STARTTLS, revocation lookup, telemetry, or other application
data is sent. An opt-in setting can rescan when the project opens; it is disabled
by default because it creates outbound connections.

## cert-manager YAML and Helm Validation

CertView recognises `cert-manager.io/v1` `Certificate`, `Issuer`,
`ClusterIssuer`, and `CertificateRequest` resources in YAML and Helm templates.
The bundled JSON Schema is generated reproducibly from the official
cert-manager v1.22.0 CRDs and provides completion, validation, and field
documentation. Hovering a resource summarizes the SANs, validity, key,
rotation policy, and issuer that will be requested. `CertificateRequest` is
intentionally hover-only.

The **cert-manager resource validation** inspection reports:

- `issuerRef` values whose Issuer or ClusterIssuer is absent from the project
- empty certificate names and SANs that do not cover Ingress or Gateway hosts using the same `secretName`
- invalid or very short `duration` / `renewBefore` values
- RSA keys below 2048 bits, unsupported algorithms or ECDSA sizes, and explicit `rotationPolicy: Never`
- HTTP-01 solvers without one ingress selector, credential-less Cloudflare/Akamai/DigitalOcean DNS-01 solvers, and missing CA signing Secrets

ACME, CA, and SelfSigned issuers receive semantic validation; other issuer
types still receive CRD completion and hover. Dynamic Helm values are not
reported as missing project references. Disable the inspection under
**Settings | Editor | Inspections | CertView**. The versioned catalog,
generator, input URLs, and SHA-256 hashes live under
`src/main/resources/catalog/cert-manager/` and
`scripts/cert-manager-catalog/`.

## PEM Bundle Review

A `.pem`, `.crt` or `.cer` file with several PEM blocks, or a certificate and
private key pair, is reviewed offline. Findings show as highlights in the Text
tab (and in the Problems tool window) and as a **PEM bundle review** banner in
the certificate viewer:

| Check | Severity |
| --- | --- |
| The private key does not match the leaf certificate (their public keys, SPKI, differ). Servers reject this pair with "key values mismatch". | Error |
| The private key is encrypted, so it cannot be checked. CertView never asks for key passwords. | Info |
| The chain is out of order: each certificate must be followed by the one that signed it (leaf → intermediates → root). | Warning |
| The issuer of the leaf is not in the file and the leaf is not self-signed, so an intermediate is probably missing. | Info |

- **Reorder certificate chain** (Alt+Enter in the Text tab, or **Reorder chain**
  in the banner) moves the certificate blocks into leaf → intermediates → root
  order. The PEM blocks are not changed, text above a certificate (such as
  `openssl s_client -showcerts` headers) moves with it, and private key blocks
  stay where they are.
- A file with only certificates is checked against a private key in a sibling
  `.key` file with the same name (`server.crt` ↔ `server.key`), and a file with
  only a key against a sibling `.crt`, `.pem` or `.cer`.
- A leaf plus intermediate without the root (a normal `fullchain.pem`) is not
  reported: clients get the root from their trust store.
- RSA, EC, Ed25519 and Ed448 keys are supported in PKCS#8
  (`PRIVATE KEY`), PKCS#1 (`RSA PRIVATE KEY`) and SEC1 (`EC PRIVATE KEY`)
  form.
- Turn the review off in **Settings | Editor | Inspections | CertView | PEM
  bundle review**; this also hides the banner.

The review never downloads missing certificates, checks revocation or decrypts
keys, and private key material never appears in its messages.

## Certificate Radar

The **Certificate Radar** tool window lists certificate problems across the
whole project:

| Finding | Severity |
| --- | --- |
| Expired certificate | Error |
| Certificate expiring within the threshold (30 days by default, capped at a third of the lifetime so 6-day certificates are not always "expiring") | Warning |
| Weak key: RSA or DSA under 2048 bits, EC under 256 bits | Warning |
| PEM chain out of leaf → intermediates → root order (same check as the bundle review) | Warning |
| Self-signed end-entity certificate (root CAs are not reported) | Info |
| Password-protected keystore that was not scanned | Info |
| Public TLS lifetime exceeds the current SC-081 maximum | Error |
| Lifetime needs renewal automation before a future SC-081 reduction | Warning |
| Publicly-trusted chain with an ECDSA P-256 CA certificate, root or intermediate: from 2027-03-15 [Chrome 164](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) and [Microsoft Edge](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/) reject it, including certificates already issued. When the P-256 CA is the root, the finding adds that [Windows stops trusting it on 2027-02-23](https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md). A leaf's own P-256 key does not count; only chains that reach a root of the JDK `cacerts` the IDE runs on are checked, so private CAs are never reported. The viewer shows the same finding in a banner | Warning, Error from 2027-03-15 (from 2027-02-23 for a P-256 root) |
| Public TLS certificate asserts both serverAuth and clientAuth ([Chrome Root Program Policy 1.8 §1.3.2](https://googlechrome.github.io/chromerootprogram/crp/policy/): serverAuth-only from 2027-03-15) | Info, Warning when issued from 2027-03-15 |

- It scans the certificate and keystore extensions listed above in project
  content (excluded folders and libraries are skipped), in the background, when
  the project opens, and shows a notification when something has expired or is
  about to. **Rescan** in the tool window runs it again.
- A keystore is read only when it opens without a password or its password was
  remembered with **Remember password** in the viewer.
- **Check Revocation** is an explicit network action. It prefers authenticated
  OCSP when the leaf advertises an OCSP AIA URL and downloads and verifies a
  CRL distribution point when there is no OCSP URL or the responder fails or
  times out; the result names the method that answered. Results are cached
  briefly; every request has a seven-second timeout and a 10 MiB response
  limit. This CRL fallback is important for issuers such as Let's Encrypt,
  whose OCSP service ended in 2025. Short-lived certificates (at most 7 days,
  10 before 2026-03-15) without OCSP or CRL are reported as exempt under the
  CA/B Forum Baseline Requirements instead of a bare unknown.
See the official [CA/B Forum SC-081 ballot](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/),
[RFC 9919 SHA-256 OCSP profile](https://www.rfc-editor.org/rfc/rfc9919.html), and
[Let's Encrypt OCSP end-of-life notice](https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life.html).
- Double-click a finding (or press Enter) to open the file.
- Files larger than 8 MB are skipped, and a scan stops after 2,000 files.
- **Settings | Tools | CertView X.509 | Certificate Radar | Expiry warning
  threshold** accepts 1–3650 days, with a 30-day default. Values such as 30,
  60, and 90 days drive the full scan, its finding counts, and expiry
  notifications, as well as the viewer validity banner. Applying a change
  automatically refreshes an existing or in-flight Radar report.
- The same settings page holds the scan-on-open switch and per-project excluded
  paths (glob patterns such as `build/**` or `**/test-fixtures/**`).

## Tools

**Tools | CertView** includes the certificate tools and the keystore manager. Certificate actions work on the file
selected in the Project view or open in the editor:

- **Convert to PEM**: writes the certificates of a PKCS#12, JKS or JCEKS
  keystore (asking for its password, or using a remembered one), or of a DER
  or PKCS#7 file, to `<name>.pem` next to it. Private keys are never exported.
- **Generate Self-Signed Certificate...**: creates an RSA 2048/3072 or EC
  P-256/P-384 key and a TLS server certificate with the common name, DNS names
  (wildcards allowed), IP addresses and validity you choose. It writes `<name>.p12` (key and
  certificate, protected by the password you enter) and `<name>.pem`
  (certificate only) next to the selected file. The private key is never shown
  and exists only inside the PKCS#12 file. Built with the JDK only.
- **Local Development CA...**: creates `CertView Local Dev CA <user>@<host>`
  in the IDE configuration directory with an encrypted private key, then issues
  certificates for `localhost`, multiple hostnames, wildcards, IPv4 and IPv6
  SANs. Validity is configurable up to 825 days. Each issue exports a PEM key,
  PEM certificate, password-protected PKCS#12 and JKS without overwriting
  existing files. The mkcert-style PEM key is unencrypted, so the UI requires
  a separate warning confirmation and uses owner-only permissions where supported.
  Install/uninstall supports Linux
  (`update-ca-certificates`/`update-ca-trust`), macOS (`security`), Windows
  (`certutil`) and the IDE/JDK `cacerts`; CertView shows the exact command and
  asks for confirmation every time, so trust is never installed silently.
  The command runs in the IDE terminal; with the Terminal plugin disabled,
  CertView copies it to the clipboard instead.
- **Compare Certificates...**: with two files selected (or chosen in a file
  dialog), shows both certificates field by field and highlights what differs,
  for example what a renewal changed. A chain file is compared by its first
  certificate.
- **Create or Manage Keystore...**: creates JKS or PKCS#12 stores; imports
  PEM/DER certificates, private keys and chains, or PKCS#12 entries; exports
  certificates, chains, explicitly confirmed unencrypted keys, or protected
  PKCS#12 entries; renames/deletes aliases; changes keystore/entry passwords;
  converts JKS ↔ PKCS#12 or exports PEM; generates RSA/EC key pairs with a
  self-signed certificate or PKCS#10 CSR; and compares entries. Every
  replacement requires confirmation and creates a unique sibling `.bak` first.
  Passwords stay in memory and are never logged. See
  [keystore parity and safety](docs/keystore-parity.md).
- **Embedded certificates**: a gutter icon marks certificates inside other
  files: PEM blocks, base64 `tls.crt`, `ca.crt` and `caBundle` values of
  Kubernetes Secrets and Helm values, kubeconfig `certificate-authority-data`
  and `client-certificate-data`, Traefik `acme.json` `certificate` bundles,
  SAML `<ds:X509Certificate>` elements and JWKS `x5c` entries. Its tooltip
  shows subject, issuer, validity, SANs and SHA-256; a click opens the
  certificates in the viewer as a read-only in-memory file. Only values that
  decode to an X.509 certificate count and private keys (`tls.key`,
  `client-key-data`, acme.json `key`) are never decoded. Turn it off under
  Settings | Editor | General | Gutter Icons.
- **Inspect Selection as Certificate** (editor context menu): opens the
  certificates in the selected PEM, base64 DER or base64 PEM text in the viewer.
- **Fetch Certificate Chain from Host...** (also on the Certificate Radar
  toolbar): enter `host[:port]` (443 by default) and an optional server name
  (SNI). CertView performs a TLS handshake and opens the chain the server sent,
  in the order received, as a read-only file in the viewer. A banner reports
  the protocol and cipher, whether the chain validates against the IDE trust
  store or the JDK trust store, and whether the hostname matches the leaf's
  Subject Alternative Names; the validity banner and the PEM bundle review
  (chain order, missing intermediate) apply as for any PEM file. **Save as
  PEM** writes the chain to a file. CertView records the chain and then ends
  the handshake, so broken chains can be inspected without completing a
  connection; nothing is added to a trust store, the IDE proxy settings are
  honoured, and no application data is sent. The fetch times out
  after 10 seconds.

Certificate tools never overwrite an existing file: they add `-2`, `-3`... to
the name. The keystore manager can replace a store only after explicit
confirmation and an automatic `.bak` backup.

## IntelliJ Usage

1. Install the plugin from
   [JetBrains Marketplace](https://plugins.jetbrains.com/plugin/30727-x-509-certificate-viewer).
2. Open a supported certificate or keystore file from the Project view.
3. The custom certificate viewer opens instead of the default editor.
4. Password-protected keystores prompt for a password in the IDE.
5. Certificate metadata and validity information are shown in the viewer.

## Examples

The [`examples/`](examples/README.md) folder contains safe, commented inputs
that map the principal workflows to an expected result:

- [unordered PEM chain](examples/certificates/unordered-chain.pem) for viewer,
  lint highlight, Problems entry, and reorder quick-fix behavior;
- [cert-manager resources with intentional findings](examples/cert-manager/certificate-with-findings.yaml)
  for schema completion and six cross-resource diagnostics;
- [Remote Hosts Radar manifest](examples/remote-hosts/certview-hosts.yaml) for
  parser feedback and an explicit, user-started TLS scan; and
- [disposable keystore walkthrough](examples/keystore/README.md) for PKCS#12,
  JKS, password, export, and conversion flows.

CI opens and asserts the static examples through the same parsers and
inspections used by the plugin.

## Settings

The settings below are generated from the controls registered by
`com.architect.certviewer.settings` in [`plugin.xml`](src/main/resources/META-INF/plugin.xml)
and backed by [`CertViewSettings.kt`](src/main/kotlin/com/architect/certviewer/settings/CertViewSettings.kt).

| Setting | Scope | Default | Effect |
| --- | --- | --- | --- |
| Expiry warning threshold | Application | 30 days (1–3650) | Certificate Radar flags expiry within this many days in full scans, finding counts, refreshes, and notifications; the viewer validity banner uses the same value. Applying a change refreshes an existing Radar report. |
| Scan the project when it opens | Application | On | Runs Certificate Radar on local project files and notifies about expiry. |
| Note public TLS certificates that assert both serverAuth and clientAuth | Application | On | Certificate Radar notice for the Chrome Root Program serverAuth-only requirement (2027-03-15). |
| Excluded paths | Project | None | Skips project-relative glob patterns such as `build/**`. |
| Scan `certview-hosts.yaml` when the project opens | Application | Off | Creates outbound TLS handshakes for the listed hosts; remains opt-in. |
| Occasionally ask for a Marketplace rating | Application | On | Allows at most two prompts, never in the first session. |
| PEM bundle review inspection | Project/IDE inspection profile | On | Reports chain order, missing issuers, and key mismatch in PEM text. |
| cert-manager resource validation | Project/IDE inspection profile | On | Reports schema, issuer, renewal, key, and workload-reference problems. |

Application and project controls are under **Settings | Tools | CertView
X.509**. Inspection controls are under **Settings | Editor | Inspections |
CertView**.

## FAQ and troubleshooting

**Why does a certificate open as text?** CertView only claims supported
extensions or files whose content is a recognized PEM/DER document. Use the
viewer tab beside **Text** for editable PEM, CRT, CER, CSR, and REQ files.

**Why was a keystore skipped by Certificate Radar?** Password-protected stores
are scanned only after you choose **Remember password** in the viewer. Files
larger than 8 MiB are skipped by Radar; the interactive viewer accepts stores
up to 10 MiB.

**Why is revocation status unavailable?** Revocation is an explicit network
operation. The certificate must advertise a usable OCSP or CRL endpoint, and
the response must arrive and verify within the documented limits. A missing or
unreachable endpoint is not proof that a certificate is valid.

**Why does OpenSSL 3 reject a PKCS#12 file that CertView opens?** Older stores
can use RC2-40, 3DES, or SHA-1. CertView identifies those algorithms and shows
the exact `openssl pkcs12 -legacy` migration command; do not weaken global
OpenSSL configuration.

**The IDE reports an exception or freezes on a sample. What should I include?**
Open a [bug report](https://github.com/JuanTorchia/X-509-Certificate-Viewer/issues/new?template=bug_report.yml)
with the CertView version, IDE/build, OS, format, reproduction steps, and the
smallest generated or sanitized sample. Never attach a private key or customer
certificate.

## Compatibility

| Component | Supported baseline | Validation |
| --- | --- | --- |
| JetBrains IDEs | IntelliJ Platform 2026.1 / build 261 or newer | Plugin Verifier currently covers IDEA Ultimate 2026.1.4, 2026.2.2, and 2026.3.1. The descriptor intentionally has no `until-build` cap. |
| Build runtime | JDK 21 | Gradle wrapper and CI use JDK 21. |
| VS Code sibling | VS Code 1.85 or newer | See the [VS Code repository](https://github.com/JuanTorchia/certificate-viewer-open-vscode). |

## Privacy And Rating Prompt

CertView makes no network requests except TLS handshakes you start with
**Fetch Certificate Chain from Host...** or **Remote Hosts Radar**, and the
OCSP/CRL requests you explicitly start with **Check Revocation**. The viewer never shows key bytes; the
keystore manager exports them only after a separate warning and explicit
confirmation. After several days of use (never in the first session) it may ask once
or twice for a JetBrains Marketplace rating; choose **Don't ask again** or turn
it off in **Settings | Tools | CertView X.509**.

## Project Status

This repository is the IntelliJ Platform implementation of the viewer. The
current focus is hardening parser behavior, improving real fixtures and tests,
polishing Marketplace metadata, and keeping the contributor workflow simple.

Active work is tracked in:

- [Roadmap](docs/ROADMAP.md)
- [Public contributor readiness milestone](https://github.com/JuanTorchia/X-509-Certificate-Viewer/milestone/1)
- [Roadmap discussion](https://github.com/JuanTorchia/X-509-Certificate-Viewer/discussions/24)
- [Project wiki](https://github.com/JuanTorchia/X-509-Certificate-Viewer/wiki)
- [Open issues](https://github.com/JuanTorchia/X-509-Certificate-Viewer/issues)
- [Dependency health policy](docs/DEPENDENCY_HEALTH.md)
- [Release policy](docs/RELEASE_POLICY.md)
- [Marketplace screenshot workflow](docs/MARKETPLACE_SCREENSHOTS.md)

## Build From Source

Requirements:

- JDK 21
- IntelliJ Platform Gradle Plugin 2.x
- Gradle 9.x through the included wrapper
- IntelliJ Platform 2026.1.x as the lowest build target

Published builds declare support from IntelliJ Platform 2026.1 onward without
an artificial upper cap. CI guards the generated descriptor and Plugin
Verifier checks IntelliJ IDEA Ultimate 2026.1.4, 2026.2.2, and 2026.3.1.
Keeping the build target on the lowest supported platform preserves
compatibility across the Java 21 to Java 25 IDE runtime transition.

Build:

```bash
./gradlew build
```

On Windows, prefer the repo-local environment script so Gradle uses JDK 21:

```powershell
.\scripts\dev-env.ps1 .\gradlew.bat build --no-daemon
```

Full functional validation, including parser tests, IntelliJ UI integration,
and plugin build:

```powershell
.\scripts\dev-env.ps1 .\gradlew.bat validateFunctional --no-daemon
```

The plugin ZIP is generated under:

```text
build/distributions/
```

Full Windows setup is documented in
[docs/DEVELOPMENT_WINDOWS.md](docs/DEVELOPMENT_WINDOWS.md).

## Repository Layout

| Path | Purpose |
| --- | --- |
| `src/main/kotlin/` | IntelliJ Platform plugin source code. |
| `src/test/kotlin/` | Parser and plugin tests. |
| `src/main/resources/META-INF/plugin.xml` | JetBrains plugin metadata and extension registrations. |
| `build.gradle.kts` | Gradle build for the plugin. |
| `.github/workflows/` | CI, security, quality, and release workflows. |
| `.github/dependabot.yml` | Daily dependency update automation for Gradle and GitHub Actions. |
| `examples/` | User-facing sample inputs asserted in CI. |
| `docs/` | Development, roadmap, and dependency health notes. |

## Security And Quality

This project handles security-adjacent files, so maintenance is intentionally
conservative:

- Dependabot checks Gradle and GitHub Actions dependencies daily.
- Dependency Review blocks high-severity dependency findings in PRs.
- CodeQL analyzes Java/Kotlin code.
- Gradle build, tests, and the 2026.1/2026.2 Plugin Verifier matrix run in CI.
- The generated Marketplace descriptor is checked for an accidental upper
  compatibility cap, and Plugin Verifier covers the supported 2026.1/2026.2
  range.
- Merging to `main` does not publish to JetBrains Marketplace; releases follow
  the explicit [release policy](docs/RELEASE_POLICY.md).
- UI Integration runs the full `validateFunctional` gate as an experimental,
  non-blocking signal while the IntelliJ sandbox test is stabilized.
- Certificate and keystore inputs have explicit size limits and oversized
  files are rejected before parser work starts.
- Secret scanning and push protection are expected at the repository level;
  GitGuardian may also appear as an external app check when enabled by the
  repository owner.
- Real private keys, customer certificates, keystores, signing credentials, and
  Marketplace tokens must never be committed.

Security-sensitive findings should be reported privately. See
[SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome when they are scoped, testable, and clear about the
certificate formats affected. Good first contributions include:

- generated certificate fixtures for parser tests
- malformed input test cases
- clearer parser error states
- UI polish with before/after screenshots
- Marketplace and documentation improvements
- compatibility checks for newer JetBrains IDE builds

Current contributor entry points:

- [Good first issues](https://github.com/JuanTorchia/X-509-Certificate-Viewer/labels/good%20first%20issue)
- [Help wanted issues](https://github.com/JuanTorchia/X-509-Certificate-Viewer/labels/help%20wanted)
- [Public contributor readiness milestone](https://github.com/JuanTorchia/X-509-Certificate-Viewer/milestone/1)
- [Roadmap discussion](https://github.com/JuanTorchia/X-509-Certificate-Viewer/discussions/24)

Start with [CONTRIBUTING.md](CONTRIBUTING.md) and look for
[`good first issue`](https://github.com/JuanTorchia/X-509-Certificate-Viewer/labels/good%20first%20issue)
or [`help wanted`](https://github.com/JuanTorchia/X-509-Certificate-Viewer/labels/help%20wanted).

## Author

Built by [Juan Torchia](https://github.com/JuanTorchia), a Software Architect
focused on secure enterprise systems, digital trust, PKI/X.509 tooling, digital
signature workflows, and AI-assisted engineering.

- Website: [juanchi.dev](https://juanchi.dev/en)
- LinkedIn: [linkedin.com/in/jtorchia-dev](https://www.linkedin.com/in/jtorchia-dev/)
- Public lab: [juanchi.dev/lab](https://juanchi.dev/en#lab)

## License

This project is licensed under the [Apache License 2.0](LICENSE).
