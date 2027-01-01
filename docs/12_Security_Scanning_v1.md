# 12. Security Scanning

The `eXplosion security scans` workflow (`.github/workflows/security.yml`) runs on pull
requests to `dev`, pushes to `dev`, every Monday, and on demand. It uses free
scanners only and needs no repository secrets. The `eXplosion CI` build workflow is
separate and unchanged.

## Scans

| Job | Tool | What it checks | Fails the job when | Results |
| --- | --- | --- | --- | --- |
| `CodeQL (java-kotlin)` | CodeQL, `security-extended` queries, build mode `none` | Java source of all modules | Never (report only, see below) | Code scanning, category `/language:java-kotlin` |
| `CodeQL (actions)` | CodeQL | GitHub Actions workflows | Never (report only) | Code scanning, category `/language:actions` |
| `Trivy image scan` | Trivy (container image pinned by digest) | The image built from `auth-api/Dockerfile`: Alpine packages and the Java libraries packed in the Spring Boot JAR | A CRITICAL or HIGH vulnerability has a fixed version and is not accepted in `.trivyignore.yaml` | Code scanning, category `trivy-image` (all severities, accepted findings included); the job log lists the failing findings |
| `Gitleaks secret scan` | gitleaks CLI (container image pinned by digest) | The full Git history of the checked-out ref | Any finding that is not listed in `.gitleaksignore` | Code scanning, category `gitleaks` (secrets redacted) |
| `Submit Gradle dependency graph` | `gradle/actions/dependency-submission` | Resolved Gradle dependencies | Submission fails | Dependency graph and Dependabot alerts (pushes to `dev` and manual runs only) |

### What the image scan covers

The scan builds `auth-api/Dockerfile`. Production does not use that file: it
builds the auth runtime image from `infrastructure/docker/auth.Dockerfile` in
the [`albedo-infrastructure`](https://github.com/pulbhaba/albedo-infrastructure)
repository, which downloads the release JAR. Both use the
`eclipse-temurin:17-jre-alpine` base image.

- **Java library findings** apply to both images, because they contain the same
  Spring Boot JAR.
- **OS package findings** apply to the production image only while both
  Dockerfiles stay aligned: the same base image and the same `apk upgrade` step
  in the runtime stage. When you change the runtime stage of one file, make the
  same change in the other.

Why these tools:

- The build has no Gradle lockfiles, so lockfile scanners (OSV-Scanner,
  `trivy fs`) cannot see the resolved dependencies. Scanning the built image
  covers the transitive libraries in the JAR and the runtime OS packages in
  one pass. OWASP Dependency-Check was not used because it is slow and needs
  an NVD API key.
- Trivy and gitleaks run from their official container images pinned by
  digest instead of third-party wrapper actions, so a moved action tag cannot
  change what runs. Update the tag and digest together in the workflow `env`.
  The third-party `gradle/actions` action is pinned by commit SHA for the same
  reason; GitHub-owned actions use major tags like `auth-ci.yml`.
- The gitleaks CLI is MIT licensed. The `gitleaks/gitleaks-action` wrapper
  needs a license key for organization-owned repositories, so it is not used.
- Pull request runs do not submit the dependency graph, because that needs a
  write token. Pull request dependency changes are still checked by the image
  scan.

The weekly run fails when a newly published vulnerability affects an
unchanged dependency. Fix it or accept it as described below.

## Viewing findings

Open the repository **Security** tab, then **Code scanning**, and filter by
tool (`CodeQL`, `Trivy`, `gitleaks`). Pull requests show new alerts in the
**Checks** tab and as annotations. Dependabot alerts for the submitted Gradle
dependency graph appear under **Security**, **Dependabot**.

To reproduce a scan locally (Docker required, from the repository root):

```bash
docker build -f auth-api/Dockerfile -t explosion-api:scan .
docker save explosion-api:scan -o image.tar
docker run --rm -v "$PWD:/work" ghcr.io/aquasecurity/trivy:0.77.0 \
  image --input /work/image.tar --scanners vuln \
  --severity CRITICAL,HIGH --ignore-unfixed \
  --ignorefile /work/.trivyignore.yaml --exit-code 1

docker run --rm -v "$PWD:/repo" \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/repo \
  ghcr.io/gitleaks/gitleaks:v8.30.1 git /repo \
  --gitleaks-ignore-path /repo/.gitleaksignore --redact
```

## Handling false positives and accepted risk

Every exception must say why it is safe or where the fix is tracked.

- **Trivy**: add an entry to `.trivyignore.yaml` with the CVE `id`, the exact
  package URL under `purls` (so other versions are still reported), an
  `expired_at` date, and a `statement` that links the tracking issue or
  explains why the finding does not apply. Expired entries stop suppressing
  the finding, so the gate fails again until the issue is fixed or the
  exception is reviewed. The dependency baseline from when the scan was
  introduced was cleared by the Spring Boot 3.5 upgrade (#59). The
  `spring-webmvc` findings fixed only in Spring Framework 7 were cleared by the
  Spring Boot 4 upgrade, so the file has no entries today.
- **Version overrides**: `auth-api/build.gradle` raises Jackson 2
  (`jackson-2-bom.version`) above the Spring Boot managed version to pick up
  CVE fixes. Only the SendGrid and AWS libraries use Jackson 2. Remove the
  override once the managed version is at least as new. BouncyCastle is pinned
  there too, because Spring Boot does not manage it.
- **OS packages**: the runtime stage of `auth-api/Dockerfile` runs
  `apk upgrade`, so Alpine fixes published after the base image was built are
  applied. Keep `infrastructure/docker/auth.Dockerfile` in step, or the
  production image will not get these fixes (see "What the image scan
  covers"). A remaining OS finding usually means the base image tag needs a
  newer release.
- **Gitleaks**: if a finding is a test fixture, documentation example, or
  local development value, add its fingerprint (`<commit>:<file>:<rule>:<line>`,
  printed in the job log and SARIF) to `.gitleaksignore` with a comment. For
  new code, a `gitleaks:allow` comment on the same line also works. If a real
  secret was committed, rotate it first: removing it from history does not
  make it safe.
- **CodeQL**: dismiss the alert in the code scanning UI with a reason
  (false positive, used in tests, won't fix) and a comment. Dismissals are
  kept per alert and are visible to all maintainers.

## Repository settings

The workflow works with the default settings of a public repository. These
optional settings make the results more useful:

- **Code scanning merge protection**: CodeQL is report only in the workflow.
  To block pull requests on new CodeQL alerts, add a branch ruleset for `dev`
  with "Require code scanning results" (CodeQL, high or higher).
- **Dependabot alerts**: enable them under Settings, Advanced Security so the
  submitted dependency graph produces alerts.
- **CodeQL default setup** must stay disabled; this workflow is the advanced
  setup, and GitHub rejects advanced CodeQL uploads while default setup is on.
