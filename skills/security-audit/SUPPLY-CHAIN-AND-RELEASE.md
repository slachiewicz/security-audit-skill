# Supply Chain and Release Hunting

#### When to use this file

Reach for this file when the target resolves dependencies, builds from untrusted contributions, runs CI, creates release artifacts, signs or promotes builds, loads plugins, or updates deployed software. This domain covers trust handoffs from source and dependency to the artifact a user runs. Use `MEMORY-SAFETY-AND-BINARY.md` for flaws inside a local binary loader and `CLOUD-AND-DEPLOYMENT.md` for runtime workload authority.

Split large targets into dependency resolution, CI isolation, artifact provenance, release authorization, and updater/plugin trust.

## Core discipline (include in every agent prompt for this domain)

```
- A mutable or known-vulnerable dependency is not a finding by itself. Show who can influence resolution, which build consumes it, and what execution or release boundary follows.
- Follow integrity across every handoff: source identity, resolved inputs, build worker, artifact identity, test result, signature/attestation, promotion, and update consumer.
- CI configuration is authorization code. Establish which event triggered a workflow, whose code runs, which secrets and tokens exist, and what it may publish or mutate.
- A checksum fetched from the same untrusted location as the artifact does not establish independent integrity. Identify the trusted root and failure behavior.
- Use `confirmed` for in-repo control-flow failures with either bounded local validation or a source proof that rules out every runtime, configuration, and deployment fact. Use `needs_validation` for branch protection, hosted-runner, registry, signing-service, or production promotion facts that are not observable.
```

## Dependency and build-input attack classes (subagent_type: `general`)

**Dependency source and namespace confusion**
Resolver configuration can select an unintended public/private namespace, fallback registry, mirror, repository, or source URL. Review package names, source priority, lockfile and checksum use, alternate build files, platform-specific resolution, and first-install versus update behavior.

**Mutable and unbound build inputs**
Builds consume branches, tags, unverified submodules, downloaded tools, generated assets, remote includes, floating CI actions, or container tags whose content can change without source review. Require a lower-trust writer and a path into trusted build output; reproducibility by itself does not prove authenticity.

**Generated-source and codegen provenance gaps**
Schemas, vendored archives, generated clients, localization, documentation examples, or binary blobs produce executable or shipped content without the same review and integrity gate as source. Compare local regeneration with committed output and verify who controls input and generator.

**Build-context inclusion**
Secrets, local configuration, repository metadata, test fixtures, or developer artifacts enter a package or image because the build context and ignore rules exceed intended release inputs. Confirm that the resulting artifact exposes a real credential, private data, or privileged configuration.

## CI and automation attack classes (subagent_type: `general`)

**Untrusted code in a privileged workflow**
A pull request, issue comment, fork, dependency update, or external event runs contributor-controlled code with protected secrets, write tokens, deployment authority, or a trusted runner. Compare trigger type, checkout ref, approval gate, environment protection, and permission narrowing. Do not assume repository-host defaults that are not in source.

**Workflow command and expression confusion**
Attacker-controlled branch names, commit messages, issue fields, artifact names, matrix values, or generated output enter shell commands, template expressions, paths, or privileged workflow inputs without canonical validation.

**Cache, artifact, and workspace trust mixing**
A lower-trust job can populate a cache, artifact, shared workspace, or output that a higher-trust job later restores and executes or releases. Review cache keys and namespaces, artifact producer identity, digest binding, retention, and whether promotion re-resolves by mutable name.

**Automation identity overreach**
CI jobs receive permissions beyond the operation, repository, environment, or duration needed, and untrusted job inputs can select the affected resource. Missing least privilege alone is hardening; require a reachable privileged action.

### GitHub Actions specifics

Apply the classes above to `.github/workflows/*` and local composite actions with these concrete checks:

- **Privileged triggers.** List every workflow on `pull_request_target`, `workflow_run`, `issue_comment`, or `discussion_comment`: these run with the base repository's token and secrets while a fork or outside commenter controls part of the input. Plain `pull_request` from a fork gets a read-only token and no secrets, so it is not this class.
- **Checkout of untrusted code.** In those workflows, an `actions/checkout` of `github.event.pull_request.head.sha`, `head.ref`, `github.head_ref`, or a `workflow_run` head commit, followed by any step that executes the tree (build tool, install hooks, scripts, a local `uses: ./...` action), runs contributor code in the privileged context. No template expression is needed.
- **Template expansion into a shell.** `${{ ... }}` is substituted into the `run:` text before the shell starts, so an attacker-controlled field (PR title or body, branch name, commit message, issue or comment body, label, artifact name, `workflow_dispatch` string input) becomes shell syntax. The same value passed through `env:` and referenced as a quoted `"$VAR"` is data, not code. The sink also applies to `actions/github-script` `script:` bodies.
- **Runners.** `runs-on: self-hosted` or a custom label on a public repository with any fork-reachable trigger lets contributor code run on owner hardware; non-ephemeral runners also keep state between jobs. Record whether the runner is ephemeral and which repositories can target it; if source does not show it, the result is `needs_validation`.
- **Caches and artifacts.** A cache entry written by a fork-reachable job and restored by a default-branch or release job through a shared `key` or `restore-keys` prefix, or an artifact downloaded from a `workflow_run` and executed or released, is a trust crossing under "Cache, artifact, and workspace trust mixing".
- **Token and cloud identity.** Read the `permissions:` block (workflow and job level); a missing block inherits the repository default, which source cannot show. For OIDC to a cloud role, the trust policy's `sub` condition must pin the repository and ref or environment; `repo:ORG/*` or an `aud`-only condition lets other workflows assume the role.
- **Third-party actions.** A `uses:` pinned to a tag or branch rather than a full commit SHA is a mutable build input; it matters when the job holds secrets or write permissions.

Candidate search, before reading each workflow in full:

```bash
grep -rlE 'pull_request_target|workflow_run|issue_comment|discussion_comment' .github/workflows \
  | xargs -r grep -nE '\$\{\{ *(github\.event\.|github\.head_ref|inputs\.)|head\.(sha|ref)|self-hosted|restore-keys'
```

If `zizmor` or `actionlint` is already on `PATH`, run it over `.github/workflows` and treat each hit as a candidate for the same validation, not as a finding. Do not install either during an audit; record "not available" in the coverage ledger instead.

Common false positives:

- `pull_request_target` whose job checks out only the base ref and never interpolates event fields into a script.
- An event field used only in an `if:` condition, a `concurrency.group` string, or compared against a fixed actor or label list.
- `actions/github-script` reading `context.payload` inside the script: that is a JavaScript value, not template text.
- An expression already routed through `env:` and quoted in the shell.
- A secret-bearing job gated by an `environment:` with required reviewers; the gate is a host setting, so mark `needs_validation` unless the protection is visible.

## Release and update attack classes (subagent_type: `general`)

**Build-to-promotion substitution**
Tests, review, signature, and publication refer to mutable tags, filenames, channels, or artifact IDs rather than the same immutable digest. Check every copy, repack, architecture merge, and provenance step between build and release.

**Release authorization and signing-policy gaps**
A release or signature is accepted from the wrong workflow, repository, branch, environment, key role, or threshold. Review identity claims inside attestations and verify the consumer validates them, not just a valid signature. Rotation, expiry, and revocation must fail closed where policy requires.

**Update metadata and rollback confusion**
An updater authenticates payload bytes but not version, product, platform, channel, target path, expiry, or rollback state, or it accepts metadata and payload from different authorized transactions. Verify atomic installation and recovery behavior. A signature API call without policy binding is incomplete.

**Plugin and extension trust expansion**
An extension package gains host authority beyond its declared scope, a lower-trust publisher can replace another publisher's identity, or install/update hooks run before authenticity and capability checks. Intended installation of arbitrary same-user plugins is not a privilege boundary.

## Universal moves (apply across the above)

- Walk backward from a released digest or installed update to every source, generated input, credential, worker, cache, test result, and authorization decision.
- Compare untrusted and protected workflow events side by side. Mark each persisted channel crossing between them and require an immutable identity plus producer trust.
- Review revoked key, failed download, missing attestation, partial platform release, rollback, and registry outage paths. The failure policy is part of release integrity.

## Validation rules (apply before reporting ANY finding here)

1. Name the lower-trust actor, controllable source/cache/artifact/metadata, consuming trusted job or updater, and resulting unauthorized publication, code inclusion, secret disclosure, or privileged execution.
2. Prove artifact identity across the broken handoff. A different mutable name or unbound digest must reach a real consumer.
3. Verify built-in package-manager, repository-host, registry, and signing defaults for the pinned version. Unknown hosted controls require `needs_validation`.
4. Keep local validation bounded: use a harmless fixture repository, dummy credential marker, local registry/config, and non-production artifact namespace. Do not publish or alter a real release.
5. Return `confirmed` only with a complete source-visible handoff and meaningful result. Return `needs_validation` with the precise branch, runner, registry, signing, or deployment fact an owner must observe.
