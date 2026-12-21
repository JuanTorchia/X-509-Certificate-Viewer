# Release Policy

This project separates normal development validation from JetBrains Marketplace
publishing. Merging to `main` must never publish a plugin update.

Design discussion and implementation tracking live in
[#34](https://github.com/JuanTorchia/X-509-Certificate-Viewer/issues/34).

## Principles

- `main` is a validation branch, not a deployment trigger.
- Completed improvements accumulate on `main` until a candidate is ready.
- Pull requests must be reviewable without carrying Marketplace release risk.
- Marketplace publishing requires explicit maintainer release intent.
- Signing and Marketplace credentials are release-only secrets.
- Every public plugin version must be traceable to a GitHub Release and tag.
- Release notes must describe user-visible changes and relevant compatibility
  or security hardening.

## Release Trigger

Publishing to JetBrains Marketplace is triggered only by publishing a GitHub
Release whose tag matches:

```text
vX.Y.Z
```

Examples:

```text
v1.0.28
v1.1.0
```

The workflow strips the leading `v` and passes the remaining value to Gradle as
`-PpluginVersion`. A release tag `v1.0.28` therefore publishes plugin version
`1.0.28`. Prerelease suffixes are rejected so an EAP version cannot be sent to
the stable channel by publishing the wrong GitHub Release.

## Stable Cadence and Promotion Window

Stable releases are scheduled for Mondays, with no more than one stable release
in a week. A skipped Monday does not create a second release slot later in the
same week. Work merged after the selected candidate remains on `main` for a
future candidate.

Promotion to stable requires one exact commit already merged to `main` to meet
all of these conditions for at least 72 continuous hours:

- the candidate code does not change;
- required CI for that commit is green; and
- no regression is known from automated validation, EAP feedback, or repository
  issue reports.

The window starts when the required checks for the selected commit are green.
Choosing any later commit, including a documentation or build-only change,
creates a new candidate and restarts the 72-hour window. The stable tag and
GitHub Release must point to the commit that completed the window.

Only a remediation for a CVE or a fix for a critical crash may bypass the
Monday schedule or shorten the 72-hour window. The GitHub Release notes must
identify the exception and the evidence reviewed. The release workflow still
revalidates the candidate before publishing.

## Early Access (`eap`) Channel

Meaningful improvements can be made available through JetBrains Marketplace's
official custom `eap` channel without changing the stable listing. EAP is
opt-in and is not a destination for every merge. It is useful when a real user
or reliability improvement benefits from feedback before stable promotion.
EAP publication uses the `JetBrains Marketplace EAP` workflow and the protected
`jetbrains-marketplace` environment used by stable publication.

The workflow requires:

- a unique tag matching `vX.Y.Z-eap.N`;
- an exact 40-character commit SHA already merged to `main`;
- an EAP base version newer than the latest stable `vX.Y.Z` tag; and
- approval from the protected Marketplace environment.

The channel is fixed in the workflow and Gradle invocation; maintainers cannot
redirect a run to `default` or another user-supplied channel. Manual
`workflow_dispatch` runs are dry-runs only: they run the complete candidate
validation and retain the plugin ZIP without loading Marketplace secrets.
Publishing requires pushing the EAP tag, which also satisfies the protected
environment's existing `v*` tag policy. Do not create a GitHub Release for an
EAP tag.

For the next improvement after stable `1.9.9`, first run a dry-run from `main`:

```bash
commit_sha="$(git rev-parse origin/main)"
gh workflow run jetbrains-marketplace-eap.yml --ref main \
  -f version=1.9.10-eap.1 \
  -f commit_sha="$commit_sha"
```

Review the completed run and retained ZIP. To publish that exact source and
version, create and push the annotated tag after the dry-run succeeds:

```bash
git tag -a v1.9.10-eap.1 "$commit_sha" -m "CertView 1.9.10 EAP 1"
git push origin v1.9.10-eap.1
```

The tag-triggered run repeats validation before requesting environment approval
and loading secrets. Increment only the EAP counter for another build of the
same intended stable version. After the Monday stable `1.9.10` release, the
next EAP base must be newer than `1.9.10`.

EAP users add the plugin-scoped official repository:

```text
https://plugins.jetbrains.com/plugins/eap/30727
```

In a JetBrains IDE, open **Settings | Plugins**, select the gear icon, choose
**Manage Plugin Repositories**, and add that URL. Removing the custom repository
stops future EAP updates. Removing an installed EAP build and reinstalling from
the normal Marketplace listing returns to the available stable version.

## GitHub Actions Layout

| Workflow | Purpose | Publishes to Marketplace |
| --- | --- | --- |
| `IntelliJ Plugin Build` | Builds and tests PRs and relevant `main` changes. | No |
| `Security & Quality` | Runs dependency review, CodeQL, and Gradle quality checks. | No |
| `UI Integration` | Runs experimental `validateFunctional` sandbox coverage. | No |
| `JetBrains Marketplace EAP` | Dry-runs an exact `main` commit manually; an EAP tag repeats validation and publishes to `eap`. | Only for `vX.Y.Z-eap.N` tags, to `eap` |
| `JetBrains Marketplace Release` | Revalidates and publishes a GitHub Release tag. | Yes |

The release workflow is intentionally separate from build and quality workflows
so contributors can reason about CI without needing Marketplace credentials.

The workflow definitions are the source of truth for current automation:

- [IntelliJ Plugin Build](../.github/workflows/intellij-build.yml) runs the
  Gradle build, tests, plugin assembly, and Plugin Verifier matrix.
- [Security & Quality](../.github/workflows/security-quality.yml) runs the
  release-channel guard, Gradle quality gate, resolved-dependency scan, and
  CodeQL.
- [UI Integration](../.github/workflows/ui-integration.yml) runs the experimental
  IntelliJ sandbox validation. It is non-blocking and its result must be
  reviewed rather than described as a required green check.
- [JetBrains Marketplace EAP](../.github/workflows/jetbrains-marketplace-eap.yml)
  validates an exact `main` commit and publishes only a matching EAP tag.
- [JetBrains Marketplace Release](../.github/workflows/jetbrains-marketplace-release.yml)
  revalidates a stable GitHub Release tag before publishing.

The resulting history is available in the [changelog](../CHANGELOG.md),
[GitHub Releases](https://github.com/JuanTorchia/X-509-Certificate-Viewer/releases),
and repository [Actions](https://github.com/JuanTorchia/X-509-Certificate-Viewer/actions).
Security reports follow the [private reporting policy](../SECURITY.md), and
normal contributor validation is documented in [CONTRIBUTING](../CONTRIBUTING.md).

## Protected Environment

The `JetBrains Marketplace Release` workflow uses the GitHub environment:

```text
jetbrains-marketplace
```

Configure that environment in GitHub repository settings with:

- required reviewers
- deployment branch/tag rule allowing release tags such as `v*`
- environment-scoped secrets:
  - `PUBLISH_TOKEN`
  - `CERTIFICATE_CHAIN`
  - `PRIVATE_KEY`
  - `PRIVATE_KEY_PASSWORD`

Do not store Marketplace publishing credentials as broadly available repository
secrets once the environment is configured.

## Release Checklist

Before publishing a GitHub Release:

- Confirm the target commit is already merged to `main`.
- Record the candidate commit SHA and the time its required checks became green.
- Confirm the same commit completed the 72-hour observation window, or document
  the CVE or critical-crash exception in the release notes.
- Confirm no later change was included without restarting the window.
- Confirm PR and `main` checks passed for the release content.
- Review open issues and any EAP feedback for regressions affecting the
  candidate.
- Run or review `build`.
- Run or review `verifyPlugin`.
- Run or review `validateFunctional`; if the experimental UI job is flaky,
  document the reason and any manual IDE validation.
- Confirm `verifyPublishedCompatibility` reports `since-build=261` and no
  accidental `until-build` cap.
- Confirm JetBrains Plugin Verifier reports compatibility for IntelliJ IDEA
  Ultimate 2026.1.4, 2026.2.2, and 2026.3.1. Add newer stable IDE branches to
  the matrix before claiming their support.
- Review release notes for user-visible changes, compatibility notes, and
  security-sensitive behavior.
- Review `docs/MARKETPLACE_COPY.md` when Marketplace-facing behavior changes.
- Review Marketplace screenshots when UI behavior changes.
- Confirm no real private keys, customer certificates, signing credentials, or
  generated build artifacts are committed.

## Reproduce the Validation

These commands use tasks and scripts exercised by the repository workflows.
Run them from the repository root with JDK 21:

```bash
bash scripts/release/test-validate-channel-version.sh
./gradlew build buildPlugin --no-daemon
for version in 2026.1.4 2026.2.2 2026.3.1; do
  ./gradlew verifyPlugin --no-daemon -PverifierIdeVersion="$version"
done
```

On a Linux machine with Xvfb, reproduce the experimental UI sandbox gate with:

```bash
xvfb-run --auto-servernum ./gradlew validateFunctional --no-daemon --stacktrace
```

Windows contributors should use the repository wrapper described in
[Development on Windows](DEVELOPMENT_WINDOWS.md). The workflows linked above
remain the evidence for the exact commit selected as a release candidate.

## Contributor Expectations

External contributors do not need Marketplace credentials and should not run
release publishing. Contributor PRs should focus on source, tests, docs, parser
fixtures, UI validation, and release notes when their changes are user-visible.

Maintainers are responsible for converting merged work into a release.

## Rollback Model

Normal code changes can be reverted with a PR. Marketplace releases are external
artifacts, so the safer rollback path is usually a new patch release with a
clear fix and release note.

Avoid deleting tags or rewriting release history after a Marketplace publish
unless the release was created incorrectly and no users could reasonably have
consumed it.

## References

- JetBrains publishing guide:
  https://plugins.jetbrains.com/docs/intellij/publishing-plugin.html
- JetBrains plugin signing:
  https://plugins.jetbrains.com/docs/intellij/plugin-signing.html
- JetBrains IntelliJ Platform Plugin Template release flow:
  https://github.com/JetBrains/intellij-platform-plugin-template#release-flow
- GitHub Actions release events:
  https://docs.github.com/actions/reference/workflows-and-actions/events-that-trigger-workflows
- GitHub protected deployment environments:
  https://docs.github.com/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments
