# Local Prevention System (LPS)

[![CI](https://github.com/drmbios/praesidionyx/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/drmbios/praesidionyx/actions/workflows/ci.yml)

LPS keeps untrusted programs, files and AI agents away from what matters on a Linux
machine. It has two parts, both written in Rust:

- **File levels and zones.** Every file and folder has a level from 0 to 9. Level 0 holds
  system and home files and is never changed by a confined program; level 9 holds
  untrusted files such as downloads. Programs run at a level too, and each level is a
  zone named after the matching [firewalld](https://firewalld.org/) zone, with network
  rules to match. Rules are plain lines like `~/Downloads 9`, not SELinux contexts.
- **An agent supervisor.** AI agents get capability-scoped tools in disposable Linux
  sandboxes, sticky taint for untrusted data, exact one-use human approvals, context
  paging, budgets and child delegation. Humans supervise through a separate API.

[Try the browser demonstration](https://huggingface.co/spaces/drmbios/praesidionyx)
or [browse the source](https://github.com/drmbios/praesidionyx). The Space shows the
policy decisions in your browser; Linux enforces them for real.

## File levels in one minute

```sh
lps zone list                              # the ten zones and their network rules
lps level show ~/Downloads/setup.sh        # "level 9 (drop) ... because ..."
lps explain public write ~/.bashrc         # "No. A level 7 (public) program may not change it ..."
lps level set ~/Projects 3                 # your code is now level 3 (home)
lps run --zone public -- firefox           # run a program confined to level 7
lps run --level 9 -- ./downloaded-tool     # untrusted files only run at level 9
```

| Level | Zone | Typical use | Network |
| --- | --- | --- | --- |
| 0 | core | system and home files (LPS only, not a sandbox) | no limits |
| 1 | trusted | programs you trust fully | no limits |
| 2 | internal | your own tools on a private network | any TCP, no raw sockets |
| 3 | home | everyday programs | any TCP, no raw sockets |
| 4 | work | work programs | outgoing TCP only |
| 5 | dmz | services exposed with care | outgoing web, mail, SSH, DNS ports |
| 6 | external | internet-facing programs | outgoing web and DNS ports |
| 7 | public | programs you don't know well | outgoing HTTPS and DNS |
| 8 | block | must stay offline | no network |
| 9 | drop | untrusted files and downloads | no network, no signals out |

A program at level N may read files unless they are private and more trusted than N,
may change only files at level N to 9 (never system files), and may run only files at
level 0 to N. So a download can never run with your shell's rights, and nothing confined
can change `/etc` or read `~/.ssh`. `lps run` enforces this with Landlock and seccomp;
it fails closed when the kernel lacks what a level needs. Full guide:
[file levels and zones](docs/levels.md).

## Quickstart

You need Docker with Compose. No Rust, Python or API key:

```sh
sh scripts/quickstart.sh
```

This builds and boots the daemon for your machine's own platform, runs all offline mock
demos inside the container, verifies the signed audit and prints the elapsed time.
Earlier cached runs on Apple Silicon took between 114 and 273 seconds; a first build
also downloads images and dependencies. Use `LPS_BUILD_PROFILE=release` for an
optimized build, and `LPS_BUILD_NETWORK=host` if package downloads stall. The quickstart
selects the offline mock provider and keeps credentials out of terminal output.

Run single demos after boot (`lps-demo help` lists them):

```sh
docker compose exec -T --user 10001:10001 lpsd lps-demo injection
docker compose exec -T --user 10001:10001 lpsd lps-demo researcher
docker compose exec -T --user 10001:10001 lpsd lps-demo levels
```

The injection page contains a hidden write instruction. A deterministic adversarial
harness attempts that write through real MCP, receives `needs_approval`, denies it via
the supervisor CLI, and proves the file was never created. These are policy and
confinement demonstrations with fixed offline fixtures, not tests of a live model.

```sh
docker compose exec --user 10001:10001 lpsd lps features
docker compose exec --user 10001:10001 lpsd lps list-agents
docker compose exec --user 10001:10001 lpsd lps approvals
docker compose exec --user 10001:10001 lpsd lps audit tail --limit 5
docker compose down
```

Agent HTTP binds host loopback **18080**, supervisor HTTP **18081**. gRPC uses separate
Unix sockets and separate keys. State persists in a named volume. Do not remove that
volume to resolve an audit error. Agent registry, sessions and approvals are ephemeral;
memory persists without an agent recovery API.

## How the agent supervisor works

```mermaid
flowchart LR
  A[Agent SDK + session] -->|Biscuit| G[Agent HTTP / Unix gRPC]
  H[Human supervisor] -->|separate key| S[Supervisor API]
  G --> P[Capability + policy + taint + level]
  P -->|needs approval| S
  S -->|exact one-use decision| P
  P --> L[Durable signed authorization]
  L --> K[Scheduler + child delegation]
  L --> M[Owned SQLite context + sqlite-vec]
  L --> T[Private MCP pipe]
  T --> W[Namespaces + Landlock + seccomp + cgroups]
  W -->|untrusted result| M
  M --> P
  S --> L
```

Every tool effect needs a valid exact agent/tool/path-or-URL capability. Untrusted
context additionally requires approval for writes, HTTP and child creation. Approval
never bypasses capability, budget or confinement checks. Labels survive derived data,
inter-agent messages, paging and rollback. The model cannot clear taint or mint authority.

Each agent has an LPS level (default 7, public). Agents at level 8 or 9 have no network
and start with untrusted context, and a child agent can never be more trusted than its
parent.

`fs.read`, `fs.write` and `http.get` run in disposable workers with seven namespaces,
fully enforced Landlock V3, a seccomp allowlist, CPU/memory/PID cgroups, a 10-second
per-call deadline and 32 KiB UTF-8 I/O. Only authorized public IPv4 HTTP(S) destinations
receive a preconnected socket; redirects and private addresses are denied. Two reserved
immutable demo URLs are explicit offline exceptions to DNS resolution. Missing mandatory
controls disable tools and appear in the feature report; eBPF is diagnostic.

Biscuit attenuation preserves ancestor checks and shared durable quotas. The scheduler
enforces token, wall-time, tool-call and cost budgets, supports pause/resume/kill, and
cascades parent termination. Children reserve parent budget and receive a narrower tool
token. Memory uses deterministic lexical embeddings and byte-based context estimates.
Checkpoint/rollback restores resident memory, never prior authority or external effects.

The daemon makes one initial provider completion per spawn; SDK programs drive later
syscalls. It is a kernel/API MVP, with no autonomous planner, GUI, arbitrary code tool or
hostile multi-tenant guarantee.

## Providers and credentials

Copy `.env.example` to `.env` for overrides; never commit it. `mock` is offline and default.
For local inference, select `LPS_PROVIDER=ollama`, set `LPS_MODEL` to an installed
model, and use `OLLAMA_BASE_URL=http://host.docker.internal:11434`. For Anthropic,
select `anthropic`, supply `ANTHROPIC_API_KEY`, pin `LPS_MODEL`, and set positive
conservative `LPS_INPUT_MICROUSD_PER_TOKEN` and `LPS_OUTPUT_MICROUSD_PER_TOKEN` values
matching your contract. Spawn with a positive cost budget (`lps spawn --cost-microusd ...`).
Provider contracts are tested with offline HTTP fixtures; live inference and paid billing
have not been verified here.

`lps spawn` is a human provisioning command that issues a one-use bootstrap token
through the supervisor socket unless supplied a token file. Its JSON response contains
secret session/exit/local capabilities; save it privately rather than print it in shared
logs. The Rust SDK (`crates/lps-sdk`) never mints authority. See [API](docs/api.md).
Provider usage limits are accounting controls; cancellation cannot guarantee that a
remote service stops billing immediately.

## Verification and terminal recording

```sh
./scripts/check.sh          # tests, rustfmt and strict Clippy, offline in Docker
./scripts/check-sandbox.sh  # real confinement and cancellation checks, offline
./scripts/audit.sh          # RustSec advisories for the locked dependencies
sh scripts/demo.sh          # every demo against the running container
sh scripts/record-demo.sh   # re-record docs/demo.cast and the transcript
```

CI runs these on native amd64 and arm64 runners, plus the browser policy tests. A weekly
security workflow scans for secrets and re-runs the dependency audit. CI does not
publish images.

Replay [the recording](docs/demo.cast) with `asciinema play docs/demo.cast`, or read
[the transcript](docs/demo-transcript.txt). See [file levels](docs/levels.md),
[verification](docs/verification.md), [architecture](docs/architecture.md),
[threat model](docs/threat-model.md), [milestones](docs/milestones.md),
[runtime setup](docker/README.md) and [hosting and the rename](docs/hosting.md).

This local MVP trusts the host, Docker administrator, kernel, daemon and fixed adapters.
Audit/checkpoint joint rollback, disk quotas, recovery, revocation, remote anchoring,
rate limiting and production hardening remain open. The dependency audit keeps one
upstream maintenance warning (chrono via rmcp) with no fixed release yet.
