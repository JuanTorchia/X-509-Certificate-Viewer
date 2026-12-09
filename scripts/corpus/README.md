# Public interoperability corpus

`fetch.py` downloads the files listed by `manifest.json` into a temporary build
directory. The corpus is not redistributed with the plugin.

Every source is pinned to an immutable Git commit and records its upstream
license in the generated `index.tsv`. The sources are public test suites and
examples from Bouncy Castle, OpenSSL, OpenJDK, cert-manager, and public
Apache-2.0/MIT repositories containing cert-manager resources.

Run the corpus test locally with:

```shell
python3 scripts/corpus/fetch.py build/corpus
CERTVIEW_CORPUS_DIR=build/corpus ./gradlew test
```
