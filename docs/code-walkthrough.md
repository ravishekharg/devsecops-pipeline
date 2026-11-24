# devsecops-pipeline: code walkthrough

How to explain this project in an interview. Read it next to the scripts in `ci/`, [design.md](design.md) (threat
model) and [architecture.md](architecture.md).

## 1. The 30-second version

> "It's a CI/CD pipeline where security checks are gates, not reports, and the cluster only runs what the
> pipeline signed. Ten stages: secrets in the whole git history, SAST, dependency CVEs, Dockerfile and Kubernetes
> manifest linting, tests, image CVEs, SBOM, DAST with ZAP, then cosign signing with an SBOM attestation and Kyverno
> admission control that rejects anything unsigned. A demo job seeds one flaw per gate and requires each gate to
> fail. While building it, the image scan caught 3 HIGH CVEs in a transitive dependency the lockfile-less dependency
> scan had missed, and semgrep's public rule packs missed an f-string SQL injection, so I wrote a project rule."

## 2. File map

| File | What it does |
|---|---|
| `ci/lib.sh` | Shared helpers: `run_tool` runs each scanner as a container pinned by digest, with source copied in (not bind-mounted) |
| `ci/10-secrets.sh` … `ci/90-dast.sh` | One gate per script: gitleaks, semgrep, trivy fs, hadolint, kube-linter + trivy config, pytest + build, trivy image, syft, ZAP |
| `ci/95-sign-and-admit.sh` | Push, cosign sign + SBOM attestation, kind + Kyverno; prove signed admitted, unsigned/foreign rejected |
| `ci/96-rescan.sh` | Daily: verify the shipped image's signed SBOM, rescan it against today's CVE database |
| `ci/semgrep-rules.yaml`, `zap-rules.tsv`, `kube-linter.yaml` | Project-specific rules |
| `k8s/policy/supply-chain.yaml` | Kyverno: only our registry, signature + signed SBOM required, tag → verified digest |
| `.github/workflows/pipeline.yml`, `Jenkinsfile` | Only call the scripts in order, hold credentials, keep reports |
| `demo/break-it.sh` | Seeds one flaw per gate in a throwaway copy; each gate must go red |
| `app/` | The small FastAPI notes service the pipeline ships |

## 3. One commit traced through the pipeline

1. **10 secrets**: gitleaks over the entire history (a key deleted later is still leaked).
2. **20 SAST**: semgrep public packs + project rule `sql-built-from-strings`.
3. **30 deps**: trivy on the hashed lockfile (every transitive dependency visible).
4. **40/50 config**: hadolint on the Dockerfile; kube-linter + trivy config on the manifests.
5. **60 test + build** → image `notes-api:ci`.
6. **70 image scan**: OS + language packages; fail on HIGH/CRITICAL *with a fix*.
7. **80 SBOM**: CycloneDX + SPDX from the image.
8. **90 DAST**: run the container, ZAP baseline; rules fail on missing headers/version leaks.
9. **95 sign + admit**: push → sign by digest → attest SBOM → Kyverno in kind admits it, rejects unsigned/foreign images.
   On GitHub `main`: keyless Sigstore signing with the workflow's OIDC identity + SLSA provenance.

## 4. Deep dives (pick one)

### a) Why admission control is the point

Every scan is worthless if anyone with `kubectl apply` can run an unscanned image. Kyverno `verifyImages` checks the
image is from our registry, signed with the pipeline's key, and has a signed SBOM; `mutateDigest` rewrites the tag
to the verified digest so the tag can't be re-pointed afterwards. *The image that was scanned is the image that was
signed*: no rebuild between scan and sign.

### b) Pinning everything

Scanners pinned by **image digest**, GitHub Actions pinned by **commit SHA**, Python deps by **hash**
(`--require-hashes`). A moved tag or a compromised publisher can't change what runs in the pipeline.

### c) "Fail on fixable HIGH/CRITICAL"

A gate the team can always act on: bump a version. Unfixable CVEs stay visible in reports but don't block every
build forever. The daily rescan catches CVEs published *after* release, from the signed SBOM, with no rebuild.

### d) Portability

All logic is in shell scripts; CI YAML only orders them. Same gates on GitHub Actions, Jenkins (ran in my homelab:
all gates in ~2 minutes) or a laptop. `docker cp` instead of bind mounts because Jenkins-in-a-container talks to
the host's Docker daemon, where the workspace path doesn't exist.

## 5. Questions you'll likely get (with short answers)

| Question | Answer |
|---|---|
| SAST vs DAST? | SAST reads source without running it (finds injection patterns, unsafe calls); DAST attacks the running app from outside (headers, leaks, misconfig). They catch different things. |
| What's an SBOM for? | A signed list of exactly what's in the image, so you can answer "are we affected by CVE-X?" for shipped images without rebuilding, and verify it wasn't tampered with. |
| Keyless signing? | cosign uses the CI job's OIDC identity to get a short-lived certificate from Fulcio, and the signature goes to the Rekor transparency log. No long-lived key to leak. |
| Too many false positives? | Fail only on fixable HIGH/CRITICAL; project rules are targeted; exceptions are explicit and reviewed in the repo. |
| What isn't covered? | Runtime detection (Falco), secrets management in the cluster, policy for other namespaces, IaC for cloud resources. Listed in design.md. |

## 6. Practise before the interview

1. `bash ci/run-all.sh` (WSL with Docker), then open the reports in `reports/`.
2. `bash demo/break-it.sh` and watch each gate fail on its seeded flaw.
3. `KEEP=1 bash ci/95-sign-and-admit.sh`, then try `kubectl run` with an unsigned image in the `notes` namespace.
4. **Small change to make yourself:** add a semgrep project rule (e.g. `subprocess` with `shell=True`) plus a seeded
   case in `break-it.sh`.
