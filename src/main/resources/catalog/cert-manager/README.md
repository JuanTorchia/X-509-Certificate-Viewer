# cert-manager schema catalog

`v1.21.3/schema.json` is generated from the official `cert-manager.io/v1` CRDs.
The schema is conditional, so unrelated YAML remains unconstrained.

```sh
npm ci --prefix scripts/cert-manager-catalog
node scripts/cert-manager-catalog/update.cjs v1.21.3 src/main/resources/catalog/cert-manager/v1.21.3/schema.json
```

The metadata records the upstream tag, source URL, and SHA-256 of every input.
