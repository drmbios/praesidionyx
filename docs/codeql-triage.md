# Initial CodeQL triage (2026-10-04)

Reviewed the 33 Rust findings from CodeQL setup run 37150489158 on
`3eaa1c5e62809be7fd44b93295ab3f819c8ca6a2`, including every SARIF source-to-sink flow.
They are individually dismissed as false positives with the rationale below.
No query or class of future findings is excluded. Reopen these findings if the
host/operator trust boundary or path construction changes. These decisions are
specific to the local MVP threat model; an untrusted host is outside its boundary.

| Alerts | Source and sink review |
| --- | --- |
| [#2](https://github.com/drmbios/praesidionyx/security/code-scanning/2), [#3](https://github.com/drmbios/praesidionyx/security/code-scanning/3), [#6](https://github.com/drmbios/praesidionyx/security/code-scanning/6), [#7](https://github.com/drmbios/praesidionyx/security/code-scanning/7), [#8](https://github.com/drmbios/praesidionyx/security/code-scanning/8), [#9](https://github.com/drmbios/praesidionyx/security/code-scanning/9), [#10](https://github.com/drmbios/praesidionyx/security/code-scanning/10), [#12](https://github.com/drmbios/praesidionyx/security/code-scanning/12), [#13](https://github.com/drmbios/praesidionyx/security/code-scanning/13), [#16](https://github.com/drmbios/praesidionyx/security/code-scanning/16), [#18](https://github.com/drmbios/praesidionyx/security/code-scanning/18), [#19](https://github.com/drmbios/praesidionyx/security/code-scanning/19), [#20](https://github.com/drmbios/praesidionyx/security/code-scanning/20), [#22](https://github.com/drmbios/praesidionyx/security/code-scanning/22), [#26](https://github.com/drmbios/praesidionyx/security/code-scanning/26), [#30](https://github.com/drmbios/praesidionyx/security/code-scanning/30), [#31](https://github.com/drmbios/praesidionyx/security/code-scanning/31) | **Operator state directory.** The source is LPS_STATE_DIR, selected by the trusted operator at daemon startup. Choosing the persistence directory is intentional authority, not an agent-controlled path. Daemon APIs cannot change this environment or state_dir; fixed filenames and server-generated UUIDs are appended. The existing threat model trusts the host/operator and keeps the volume private. |
| [#1](https://github.com/drmbios/praesidionyx/security/code-scanning/1), [#5](https://github.com/drmbios/praesidionyx/security/code-scanning/5), [#11](https://github.com/drmbios/praesidionyx/security/code-scanning/11), [#14](https://github.com/drmbios/praesidionyx/security/code-scanning/14), [#15](https://github.com/drmbios/praesidionyx/security/code-scanning/15), [#17](https://github.com/drmbios/praesidionyx/security/code-scanning/17), [#21](https://github.com/drmbios/praesidionyx/security/code-scanning/21), [#23](https://github.com/drmbios/praesidionyx/security/code-scanning/23), [#24](https://github.com/drmbios/praesidionyx/security/code-scanning/24) | **Audit paths and aggregate taint.** Audit path and checkpoint are fixed names beneath the operator-configured private state directory. Read audit/checkpoint bytes are parsed and signature-verified, never used to choose a pathname. SARIF also propagates taint from successful file read/open results through verify/Kernel construction to stored paths; these bytes do not determine those paths. The checkpoint pending path is derived only from the configured checkpoint path. |
| [#25](https://github.com/drmbios/praesidionyx/security/code-scanning/25), [#29](https://github.com/drmbios/praesidionyx/security/code-scanning/29) | **Kernel field imprecision.** The reported SARIF flows propagate OLLAMA_BASE_URL and audit/public-key read results through the complete Kernel object into self.state_dir. In source, state_dir is assigned only state.to_owned(); provider URLs and file contents never determine it. Probe paths use a fresh server UUID; tool paths use authenticated registry IDs originally created as server UUIDs. No arbitrary client ID is used without registry authentication. |
| [#4](https://github.com/drmbios/praesidionyx/security/code-scanning/4), [#27](https://github.com/drmbios/praesidionyx/security/code-scanning/27), [#28](https://github.com/drmbios/praesidionyx/security/code-scanning/28) | **Delegated cgroup paths.** Cleanup paths are beneath literal /sys/fs/cgroup/agents with a UUID-validated agent identifier and a freshly generated worker UUID. Worker.group is assigned that path, not current_exe or bytes from cgroup writes. The directory-entry case removes only empty immediate subdirectories of the delegated agent cgroup. The trusted host owns delegation; workers cannot select a host cleanup path. |
| [#32](https://github.com/drmbios/praesidionyx/security/code-scanning/32) | **Trusted executable location.** current_exe is the trusted daemon executable, and with_file_name uses the fixed sibling name lps-tool. is_file only checks that installed worker. No agent/client selects the daemon installation directory; modifying the installation requires the already-trusted host/operator. |
| [#33](https://github.com/drmbios/praesidionyx/security/code-scanning/33) | **Structured bubblewrap argument.** The flagged value is the absolute current_exe path with a fixed sibling worker filename, passed as one argument after --ro-bind. /usr/bin/bwrap is fixed, no shell is used, and its executed command is fixed /worker after --. Tool names are allowlisted; resource is a positional worker argument. The binary installation directory is trusted operator authority. This flow cannot inject a shell command or a bubblewrap option. |

All four language analyses completed successfully. JavaScript, Python and Actions
reported zero findings. Dependabot reported zero alerts, and Gitleaks found zero
leaks in the complete reachable Git history. These counts describe this snapshot,
not assurance that no vulnerability exists. The unsuppressed RustSec maintenance
warning remains documented in verification.md.

The repository access review found only the owner as a collaborator, with no deploy
keys, repository webhooks, Actions secrets or self-hosted runners configured.

## Findings raised again by the LPS rename (PR #9, 2026-12-13)

The rename moved every file, so CodeQL reports the findings above again under new
alert numbers, at the same sources and sinks:

| Files | Same review as above |
| --- | --- |
| `crates/lpsd/src/main.rs`, `crates/lpsd/src/kernel.rs`, `crates/lpsd/src/auth.rs` | Operator state directory; kernel field imprecision |
| `crates/lps-audit/src/lib.rs` | Audit paths and aggregate taint |
| `crates/lps-sandbox/src/runner.rs` | Trusted executable location; structured bubblewrap argument |

The rest are new code that runs as the operator, never on agent input:

| Files | Source and sink review |
| --- | --- |
| `crates/lps-demo/src/main.rs` | The demo runner reads `LPS_STATE_DIR`, `LPS_BIN` and `TMPDIR` set by whoever runs it, and re-runs its own `current_exe` to record itself. Its temporary audit copy is a new 0700 folder that must not already exist, and the capability file is created new with mode 0600. |
| `crates/lps-levels/tests/enforce.rs` | The test re-runs its own test binary with a temporary folder it just created, then checks confinement inside it. |

These decisions are the repository owner's; reopen any of them if the trust boundary changes.
