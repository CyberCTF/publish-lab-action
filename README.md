# publish-lab-action

The one way CyberCTF labs register with the catalogue. A lab repository calls this action from its
publish workflow; the action reads the lab's `.ctf/metadata.json` and either its generated
`.isoloom/` tree (a container or VM lab) or its `cloud/lab.yml` (a cloud lab), validates them, and
calls `publishLab` on CyberBackend.

It is public so public lab repos can use it; the backend and token endpoints are passed in from organization secrets, so they live in no repo or log, not even here.

## Use it

In a lab repo, `.github/workflows/publish.yml`:

```yaml
name: Register lab
on:
  push:
    branches: [main]
  workflow_dispatch:

jobs:
  publish:
    runs-on: ubuntu-latest
    environment: production        # required: the approval gate (see Protection)
    steps:
      - uses: actions/checkout@v4
      - uses: isoloom/isoloom@v3.0.0   # the action reads the spec format via `isoloom validate --json`
        with:
          version: v3.0.0               # the action installs `latest` unless told
      - run: isoloom generate       # so providers are derived from a current tree
      - uses: CyberCTF/publish-lab-action@v1
        with:
          client_id: ${{ secrets.CYBERAUTH_CLIENT_ID }}
          client_secret: ${{ secrets.CYBERAUTH_CLIENT_SECRET }}
          backend_url: ${{ secrets.CYBERBACKEND_URL }}
          token_url: ${{ secrets.CYBERAUTH_TOKEN_URL }}
          isothrum_version: "3.0.0"  # required: the oldest Isothrum runner that runs this lab
```

All four secret values (client id/secret and the backend/token URLs) are **organization** secrets (set once for CyberCTF, scoped to the lab repos), so rotation is one place, there is no per-repo copy, and no endpoint appears in a lab repo or a log.

`isothrum_version` is **required**, and comes from the workflow, never from the lab's own files: the oldest Isothrum runner release that runs the lab, recorded as the minimum runner a launcher needs (a launcher bundling an older Isothrum hides the lab). It is `3.0.0` for every lab made with Isoloom 3.0, the runner of launcher 2.0; raise it only for a lab that needs something a later runner added. Isoloom must be **0.11 or later** (today 3.0), because the action reads the lab's spec format and Isoloom version from `isoloom validate --json`.

### A cloud lab (`cloud/lab.yml`)

A cloud lab is its own Terraform module in `cloud/` (`cloud/*.tf`) and the launcher's file beside
it, `cloud/lab.yml` (its format is the launcher's `runtime/cloud_services/lab_file.rs`). The action
registers it as runtime `CLOUD`, in the one cloud the file's top-level `provider:` names (`aws`,
`azure` or `gcp`; anything else is refused). Isoloom has no part in it: no `isoloom.yml`, no
generate step, and no spec format or Isoloom minimum is sent, only `isothrum_version`. A lab with
both `isoloom.yml` and `cloud/lab.yml` is refused. A lab still built with an Isoloom older than 3.0
from a spec's `cloud:` section (Isoloom's former `cloud-services` output, which 3.0 removed) still
registers as before, until it moves to this format. The publish workflow of a cloud lab skips the
Isoloom steps:

```yaml
    steps:
      - uses: actions/checkout@v4
      - uses: CyberCTF/publish-lab-action@v1
        with:
          # the four secrets, as above
          isothrum_version: "3.0.0"
```

CyberBackend keeps a CLOUD lab a draft until launchers run cloud labs.

## Protection against a malicious lab

A push to a lab repo must not be able to publish on its own. Two controls:

- **Approval gate.** The publish job targets a GitHub **Environment** (`production`) with **required
  reviewers**. A push starts the workflow but the publish waits for a maintainer to approve. Set this
  up once per lab repo (Settings -> Environments -> `production` -> required reviewers), or via an org
  ruleset. The org secrets should be environment-scoped to `production` so they are only available
  after approval.
- **Untrusted input.** The action treats the lab's own files as hostile and cannot be steered by them:
  - The GraphQL call is fully parameterised and every request body is a native object; nothing from
    the repo is ever interpolated into a shell command or a query string (the action is Node, not a
    shell script).
  - `repository` and `commit` come from the trusted GitHub context, never from metadata.
  - `slug` is pinned to the repository name, so a repo can only (re)publish its own lab and can never
    overwrite another lab's slug.
  - Only the calling owner (`CyberCTF` by default) may publish; another owner is refused.
  - A cloud lab's `cloud/lab.yml` must be a regular file in a real `cloud/` folder (no links), and
    only its top-level `provider:` is read, from a strict pattern, against `aws`/`azure`/`gcp`.
  - `providers` are derived from the generated tree against a fixed allowlist; unknown directory names
    are ignored, and `metadata.providers` may only narrow the set, never add a target. `qemu` (x86
    emulated on an Apple Silicon Mac) comes from a Vagrantfile generated by Isoloom 0.10 or later in
    which every VM got its network on QEMU (at most two VMs per network).
  - Every string is length-bounded and rejected if it contains control characters; `category`,
    `evidence_kind` and `capabilities` must be enum-style tokens; `difficulty` must be an integer 1..3 (the catalogue's scale).
    `launch_minutes`, when present, must be a JSON integer 1..600.
  - Credentials, the token and the endpoints are masked in the log.

## Tests

`node --test test/` runs `index.js` as a lab's workflow does, against small labs it makes in a
temporary folder, with the network stubbed (`test/fetch-stub.js`); CI runs it on every PR.

## Future hardening

Move from the org secret to keyless **GitHub OIDC**: the lab's workflow mints a short-lived OIDC
token and CyberAuth federates it (verifying the issuer and that the repo is under CyberCTF), so no
long-lived secret is stored anywhere. Needs a one-time CyberAuth change to trust GitHub's OIDC.

## Launch time (`launch_minutes` in `.ctf/metadata.json`, optional)

The minutes from launch until the lab is usable, as the lab's author measured them; the launcher
shows it as an indicative launch time ("≈ 18 min").

```json
{ "title": "...", "difficulty": 2, "evidence_kind": "secret", "launch_minutes": 18 }
```

It must be a JSON integer from 1 to 600 (`"18"`, `1.5`, `0` or `601` fail the publish). It is sent
as `publishLab`'s `launchMinutes`, which needs a CyberBackend whose `PublishLabInput` takes
`launchMinutes`. Without the field the key is not sent at all, so a lab that doesn't declare it
publishes against any backend.

## Brief (`.ctf/brief.md`, optional)

The lab's brief, in Markdown: the scene, and the accounts and addresses the player starts with
(for example "Gitea: sign in as `alice` / `alice`"). The launcher shows it above the objectives.
It must be a regular file of the repository (not a symlink), at most 20000 characters. Without the
file no brief is sent and the lab keeps the brief it has; an empty file clears it. Needs a
CyberBackend whose `publishLab` takes `contentMd`.

## Objectives (`.ctf/objectives.json`, optional)

A lab's challenges and their guided steps, checked by CyberBackend (see its
`docs/lab-objectives.md`). Without the file the lab is one challenge, `main`, from
`metadata.json`'s `evidence_kind`.

```json
{ "objectives": [
  { "key": "main", "title": "Read the admin's flag", "prompt": "Find the flag in the app.",
    "check": { "evidence": "SECRET", "format": "FLAG{%s}" }, "dev": "FLAG{...upstream...}",
    "capabilities": ["idor-exploit-http"], "hints": ["Look at how orders are fetched."],
    "steps": [ { "key": "login", "title": "Sign in", "prompt": "Which demo account works?",
                 "check": { "answer": ["test"] } } ] },
  { "key": "bonus", "title": "Static flag", "check": { "flag": "FLAG{static}" }, "optional": true }
] }
```

`check` is one of: `evidence` (a per-player value the lab claims at startup; `evidence_params`,
`format`), `flag` (a static flag, sent as its sha256 only) or `flag_sha256`, `answer` (accepted
values, case-insensitive) with an optional `answer_regex`. `dev` (the value the lab uses
without a launch token) stays in the repo and is never sent.

Two more forms for labs whose flags all derive from one per-player key (Juice Shop, WrongSecrets):
a hidden key objective `{ "key": "ctf-key", "role": "key", "title": "CTF key", "check": { "evidence": "SECRET" } }`
(delivered to the lab as `CTF_FLAG_CTF_KEY`, never shown to players), and challenges checked as
`"check": { "keyed": { "key_objective": "ctf-key", "algorithm": "hmac-sha1", "input": "<challenge name>", "encoding": "hex" } }`.
