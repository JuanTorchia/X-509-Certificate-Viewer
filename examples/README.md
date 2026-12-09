# CertView examples

These deliberately non-production fixtures let you try CertView without using
customer certificates, private keys, or live infrastructure.

| Feature | Example | Expected result |
| --- | --- | --- |
| Certificate viewer and PEM bundle review | [`certificates/unordered-chain.pem`](certificates/unordered-chain.pem) | Opens three certificates and reports that the chain is out of order; the quick fix previews leaf → intermediate → root. |
| cert-manager schema completion and diagnostics | [`cert-manager/certificate-with-findings.yaml`](cert-manager/certificate-with-findings.yaml) | Completion is available under `spec`; diagnostics report the short duration, invalid renewal window, weak/reused key, missing issuer, and Ingress hostname mismatch. |
| Remote Hosts Radar | [`remote-hosts/certview-hosts.yaml`](remote-hosts/certview-hosts.yaml) | The manifest parses without editor errors. **Scan Hosts** makes outbound TLS connections only when you explicitly run it. |
| Keystore management and format conversion | [`keystore/README.md`](keystore/README.md) | Generates disposable PKCS#12 and JKS stores, then walks through inspect, export, conversion, and password-safe behavior. |

The certificates are generated test material. They are not trusted and contain
no private key. CI parses these exact files and asserts the documented bundle,
manifest, and cert-manager diagnostics so the examples cannot silently drift.
