# Marketplace Copy

Use this copy as the source of truth for JetBrains Marketplace wording. Keep it
aligned with `README.md` and `src/main/resources/META-INF/plugin.xml`.

## Short Description

Inspect X.509 certificates, PEM chains, and Java keystores inside JetBrains IDEs.

## Long Description

CertView X.509 brings local certificate and Java keystore inspection
into JetBrains IDEs. It is built for certificate-heavy Java projects, PKI
workflows, digital identity integrations, signing systems, and secure backend
development where developers often need to inspect certificate material without
leaving the IDE.

Supported inputs include PEM, DER, CRT, CER, P7B/P7C (PKCS#7), CSR (PKCS#10),
CRL, PKCS#12, JKS, and JCEKS files. A certificate saved as .txt or .key is
recognised from its content.

The plugin can open supported files from the Project view, show certificate
metadata such as subject, issuer, serial number, validity dates, key and
signature algorithms, fingerprints and the ASN.1 structure, with a validity
banner on every file. It prompts for keystore passwords when required and can
remember them in the IDE password safe on request.

The Certificate Radar tool window scans the whole project for expired and
expiring certificates, SC-081 lifetime limits and automation needs, weak keys,
self-signed certificates and chains in the wrong order. Its expiry warning
threshold is configurable from 1 to 3650 days (30 by default), including 60-
and 90-day change windows, and also drives expiry notifications and the viewer
validity banner. Its explicit Check Revocation action uses authenticated OCSP
or a signed CRL with timeouts and a short-lived cache. Remote Hosts Radar reads
`certview-hosts.yaml`; its urgency-sorted
table reports subject, issuer, days to expiry, hostname and chain problems for
workspace TLS endpoints. Manifest diagnostics run in the editor; scans use at
most four direct TLS handshakes, time out after 10 seconds and send no
application data.

Tools | CertView creates and manages JKS/PKCS#12 keystores for free
(import/export, aliases, passwords, conversion, key/self-signed certificate or
CSR generation and entry comparison), converts certificates to PEM, generates
self-signed certificates, compares two certificates field by field and fetches
the certificate chain a TLS server sends, with trust store and hostname checks.
Everything is free.

This is a local inspection and keystore-management tool. Its point-in-time
revocation and SC-081 findings do not replace certificate path validation,
WebPKI policy validation, FIPS review, or organizational PKI
policy decisions.

## Getting Started

1. Install CertView X.509 from JetBrains Marketplace.
2. Open a supported certificate or keystore file from the Project view.
3. Review subject, issuer, serial number, validity dates, and related metadata
   in the dedicated viewer.
4. Enter the keystore password when opening PKCS#12, JKS, or JCEKS files that
   require one.

## What Is Specific About This Plugin

- Focused on local X.509 certificate and Java keystore inspection.
- Uses IDE file associations for PEM, DER, CRT, CER, CERT, P7B, P7C, CSR, CRL,
  PKCS#12, JKS, and JCEKS, and recognises certificates in .txt and .key files.
- Avoids terminal dump workflows when a developer only needs quick metadata
  inspection.
- Explicitly scoped as an inspection aid, not a certificate trust or path
  validation engine.

## Marketplace Feature Bullets

- Open PEM, DER, CRT, CER, P7B, CSR and CRL files from the Project view, with
  a validity banner and an ASN.1 view.
- Read every certificate in a PEM chain on one page: leaf, intermediates and root
  each get their own card, in file order, with all their fields and validity.
- Certificate Radar: project-wide scan for expired, expiring, weak, self-signed
  and misordered certificates plus SC-081 lifetime issues, on project open and
  on demand; revocation checks are a separate opt-in network action.
- Tools: convert to PEM, generate a self-signed certificate (PKCS#12 + PEM),
  compare two certificates.
- Fetch the certificate chain a TLS server sends (host[:port], optional SNI),
  with trust store and hostname checks, and save it as PEM.
- Inspect PKCS#12, JKS, and JCEKS keystores used by Java services and
  integrations, including visible legacy RC2-40/3DES/SHA-1 algorithm warnings
  and OpenSSL 3 migration commands.
- Review subject, issuer, serial number, validity dates, and common certificate
  fields in a native IntelliJ editor tab.
- Prompt for keystore passwords when protected stores require them, and
  remember them in the IDE password safe only when asked.
- Keep local certificate inspection inside the IDE without terminal glue or
  temporary certificate dumps.

## Tags

- X.509
- certificates
- PKI
- keystore
- Java
- IntelliJ
- JetBrains
- security tooling
- digital trust

Recommended Marketplace tag priority:

1. certificates
2. security tooling
3. Java
4. IntelliJ
5. PKI

## Links

- Plugin repository: https://github.com/JuanTorchia/X-509-Certificate-Viewer
- Author site: https://juanchi.dev/en
- Security policy: https://github.com/JuanTorchia/X-509-Certificate-Viewer/blob/main/SECURITY.md
- Issue tracker: https://github.com/JuanTorchia/X-509-Certificate-Viewer/issues
- Documentation: https://github.com/JuanTorchia/X-509-Certificate-Viewer#readme
- Questions and answers: https://github.com/JuanTorchia/X-509-Certificate-Viewer/discussions/categories/q-a
- VS Code Marketplace: https://marketplace.visualstudio.com/items?itemName=gmm.certview
- Open VSX: https://open-vsx.org/extension/gmm/certview
- Product page: https://gmmhub.net/products/certview-jetbrains

## Marketplace Admin Checklist

- Upload the reviewed screenshots `docs/assets/marketplace/certificate-viewer.png`
  and `docs/assets/marketplace/pkcs12-keystore-viewer.png` (1280x800), and
  `docs/assets/marketplace/pem-chain-viewer.png` (1840x1480).
- Set source code URL to the public GitHub repository.
- Set issue tracker URL to GitHub Issues.
- Set documentation URL to the README.
- Set license to Apache License 2.0.
- Keep donation/support links out of the plugin description; use Marketplace's
  dedicated field if needed.
