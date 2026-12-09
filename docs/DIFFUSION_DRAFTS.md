# CertView JetBrains diffusion drafts

These are approval-ready drafts only. Do not post or submit them without Juan's
explicit approval. Product-owned channels (repository, Marketplace, and GMM
Hub) are maintained separately.

## Ranked external channels

1. **JetBrains Platform Slack / community forum** — highest audience fit for a
   JetBrains-native certificate and keystore workflow; lead with concrete IDE
   integration rather than a generic launch.
2. **Reddit: r/Jetbrains and r/java** — strong fit for Java keystores, local PKI,
   and replacing repeated `keytool`/OpenSSL inspection commands. Confirm each
   community's self-promotion rules before posting.
3. **dev.to or Hashnode** — best home for a durable technical walkthrough that
   explains PEM-chain review, JKS/PKCS#12 handling, and cert-manager checks with
   reproducible examples.
4. **Hacker News: Show HN** — broader reach but lower conversion; worthwhile
   only with an engineering-focused story about offline parsing, malformed
   input limits, and cross-IDE parity.
5. **Awesome lists / PKI newsletters** — durable discovery, but submit only to
   lists that already accept developer tools and whose contribution rules the
   project satisfies.

## Short community post

**Title:** CertView: inspect X.509 certificates and Java keystores inside JetBrains IDEs

I built CertView X.509 for the certificate-heavy parts of Java development that
usually send me to OpenSSL or keytool. It opens PEM/DER certificates, PKCS#7,
CSRs, CRLs, PKCS#12, JKS, and JCEKS inside JetBrains IDEs; reviews PEM chain
order and key matching; scans projects and explicit TLS host manifests; and
validates cert-manager resources. Local files stay local, and network checks
run only when requested. The repository includes safe examples and the parser,
IDE, compatibility, and public-corpus checks used in CI.

JetBrains Marketplace: https://plugins.jetbrains.com/plugin/30727-x-509-certificate-viewer

Source and examples: https://github.com/JuanTorchia/X-509-Certificate-Viewer

## Show HN draft

**Title:** Show HN: CertView – offline X.509 and Java keystore inspection in JetBrains IDEs

CertView started as a way to inspect certificates without creating temporary
OpenSSL dumps. It now supports PEM/DER certificates, PKCS#7, PKCS#10 requests,
CRLs, PKCS#12, JKS/JCEKS, PEM chain review, cert-manager diagnostics, project
certificate radar, and explicit remote-host scans. Parsing is bounded, malformed
inputs are exercised against a pinned public corpus, and the plugin declares an
open-ended JetBrains compatibility range only after Plugin Verifier coverage.
The code, generated examples, screenshots, and release workflow are public:
https://github.com/JuanTorchia/X-509-Certificate-Viewer

## Article outline

**Working title:** Five certificate checks you can keep inside your JetBrains IDE

1. Inspect a leaf and its extensions without an OpenSSL dump.
2. Catch a misordered PEM chain and preview the corrected order.
3. Open legacy PKCS#12 and understand the OpenSSL 3 migration warning.
4. Scan project certificates and an explicit `certview-hosts.yaml` manifest.
5. Validate cert-manager issuer references, renewal windows, keys, and workload
   hostnames.

Close with the threat model: local inspection by default, explicit bounded
network actions, no telemetry, and no claim of replacing full path validation.

## Awesome-list submission draft

`[CertView X.509](https://github.com/JuanTorchia/X-509-Certificate-Viewer) — Open-source JetBrains plugin for offline X.509, PEM-chain, PKCS#12/JKS, CSR, CRL, cert-manager, and certificate-expiry inspection.`
