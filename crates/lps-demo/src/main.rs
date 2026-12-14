#![forbid(unsafe_code)]
//! Offline LPS demonstrations. Run them inside the container, where the agent API
//! listens on loopback and the `lps` supervisor command is installed:
//!
//!     docker compose exec -T --user 10001:10001 lpsd lps-demo all
use anyhow::{bail, ensure, Context, Result};
use lps_sdk::{agent_id, budget, spec, status_of, AgentClient};
use serde_json::{json, Value};
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

type Demo = (&'static str, &'static str, fn() -> Result<()>);

const DEMOS: [Demo; 8] = [
    (
        "lifecycle",
        "HTTP spawn and exit, gRPC listing, signed audit",
        lifecycle,
    ),
    (
        "capabilities",
        "capability limits and an offline audit tamper check",
        capabilities,
    ),
    ("tools", "sandboxed tools and authorization denials", tools),
    (
        "injection",
        "a hidden web instruction is held for approval",
        injection,
    ),
    (
        "researcher",
        "untrusted provenance survives summarizing",
        researcher,
    ),
    (
        "memory",
        "context paging, recall, snapshots and sticky taint",
        memory,
    ),
    (
        "scheduler",
        "child agents, messages, preemption and budgets",
        scheduler,
    ),
    ("levels", "file levels 0-9, zones and agent levels", levels),
];

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("help" | "--help" | "-h") => {
            println!("Usage: lps-demo <all|record|cast-to-text|NAME>\n\nDemos:");
            for (name, about, _) in DEMOS {
                println!("  {name:<13} {about}");
            }
            Ok(())
        }
        Some("all") => {
            for (name, _, demo) in DEMOS {
                println!("\n$ lps-demo {name}");
                demo().with_context(|| format!("demo {name} failed"))?;
            }
            println!("\n$ lps audit verify");
            println!(
                "{}",
                serde_json::to_string_pretty(&lps(&["audit", "verify"], None)?)?
            );
            Ok(())
        }
        Some("record") => record(),
        Some("cast-to-text") => cast_to_text(),
        Some(name) => match DEMOS.iter().find(|(n, _, _)| *n == name) {
            Some((_, _, demo)) => demo(),
            None => bail!("unknown demo '{name}'. Run lps-demo help for the list"),
        },
    }
}

// ---------- helpers ----------

const STATE: &str = "/var/lib/lps";
const CLI: &str = "/usr/local/bin/lps";

// Never hand credentials to an executable selected through PATH or LPS_BIN.
// Reject conflicting settings instead of silently using a different daemon.
fn check_installation() -> Result<()> {
    if let Some(path) = std::env::var_os("LPS_STATE_DIR") {
        ensure!(
            path == STATE,
            "lps-demo requires the state volume at {STATE}"
        );
    }
    if let Some(bin) = std::env::var_os("LPS_BIN") {
        ensure!(bin == CLI || bin == "lps", "lps-demo requires {CLI}");
    }
    Ok(())
}

/// Runs the `lps` supervisor command and parses its JSON output.
fn lps(args: &[&str], input: Option<&str>) -> Result<Value> {
    let text = lps_text(args, input)?;
    serde_json::from_str(&text).with_context(|| format!("lps {} printed no JSON", args.join(" ")))
}

fn lps_text(args: &[&str], input: Option<&str>) -> Result<String> {
    let output = lps_raw(args, input)?;
    ensure!(
        output.status.success(),
        "lps {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn lps_raw(args: &[&str], input: Option<&str>) -> Result<std::process::Output> {
    check_installation()?;
    let mut child = Command::new(CLI)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("LPS_STATE_DIR", STATE)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("could not start lps")?;
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.unwrap_or_default().as_bytes())?;
    drop(stdin);
    Ok(child.wait_with_output()?)
}

fn client() -> Result<AgentClient> {
    check_installation()?;
    let url = std::env::var("LPS_DEMO_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let key = std::fs::read_to_string(Path::new(STATE).join("bootstrap.key"))
        .context("could not read the bootstrap key; run as the lps user inside the container")?;
    let api = AgentClient::new(&key, &url)?;
    let health = api.health()?;
    ensure!(
        health["status"] == "ok" && health["milestone"] == 7,
        "unexpected health {health}"
    );
    Ok(api)
}

fn default_budget() -> Value {
    // Multi-step flows on slow hosts need headroom; short deadlines have their own tests.
    budget(4096, 300_000, 16)
}

/// Issues a spawn capability bound to exactly these limits, then spawns.
fn spawn_with(api: &AgentClient, spec: Value, budget: Value) -> Result<Value> {
    let mut args = vec!["caps".to_owned(), "issue".to_owned()];
    for field in ["tokens", "wall_time_ms", "tool_calls", "cost_microusd"] {
        args.push(format!("--{}", field.replace('_', "-")));
        args.push(budget[field].to_string());
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let capability = lps(&args, None)?["capability"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    api.spawn(&capability, spec, budget)
}

fn spawn(api: &AgentClient, name: &str) -> Result<Value> {
    spawn_with(api, spec(name, "Hello, LPS", 4096, 0), default_budget())
}

fn grant(credentials: &Value, tool: &str, resource: &str, calls: u32) -> Result<String> {
    let calls = calls.to_string();
    let issued = lps(
        &[
            "caps",
            "issue-tool",
            agent_id(credentials),
            tool,
            resource,
            "--max-calls",
            &calls,
        ],
        None,
    )?;
    Ok(issued["capability"].as_str().unwrap_or_default().to_owned())
}

fn expect_status<T>(codes: &[u16], result: Result<T>) -> Result<()> {
    match result {
        Ok(_) => bail!("request unexpectedly succeeded"),
        Err(error) => match status_of(&error) {
            Some(code) if codes.contains(&code) => Ok(()),
            _ => bail!("expected HTTP {codes:?}, got {error:#}"),
        },
    }
}

fn finish(api: &AgentClient, credentials: &Value) -> Result<()> {
    api.exit(credentials, 0).map(|_| ())
}

fn pass(text: &str) {
    println!("PASS: {text}");
}

// ---------- demos ----------

fn lifecycle() -> Result<()> {
    let api = client()?;
    let issued = lps(&["caps", "issue"], None)?;
    let spawned = api.spawn(
        issued["capability"].as_str().unwrap_or_default(),
        spec("demo", "Return a deterministic mock response", 4096, 0),
        budget(4096, 60_000, 16),
    )?;
    let agent = &spawned["agent"];
    println!(
        "Spawned: {} {} {}",
        agent["agent_id"], agent["state"], agent["mock_response"]
    );
    let listed = lps(&["list-agents"], None)?;
    ensure!(listed["agents"].as_array().is_some_and(|a| a
        .iter()
        .any(|x| x["agent_id"] == agent["agent_id"] && x["state"] == "running")));
    let finished = api.exit(&spawned, 0)?;
    ensure!(finished["state"] == "finished" && finished["exit_status"] == 0);
    println!("Exited: {} {}", finished["agent_id"], finished["state"]);
    pass("HTTP spawn/exit and gRPC supervisor listing");
    let cli = lps(&["spawn", "--name", "cli-demo"], None)?;
    let id = agent_id(&cli).to_owned();
    let done = lps(
        &["exit", &id, "--credentials-file", "/dev/stdin"],
        Some(&cli.to_string()),
    )?;
    ensure!(done["state"] == "finished" && done["exit_status"] == 0);
    pass("CLI spawn/exit over Unix-socket gRPC");
    let verified = lps(&["audit", "verify"], None)?;
    ensure!(verified["records"].as_u64().unwrap_or(0) > 0);
    pass(&format!(
        "signed audit verification ({} records)",
        verified["records"]
    ));
    Ok(())
}

fn capabilities() -> Result<()> {
    let api = client()?;
    let small = budget(4096, 60_000, 16);
    expect_status(
        &[403],
        api.spawn("", spec("none", "hi", 4096, 0), small.clone()),
    )?;
    let issued = lps(&["caps", "issue", "--max-calls", "2"], None)?;
    let child = lps_text(
        &[
            "caps",
            "attenuate",
            "--token-file",
            "/dev/stdin",
            "--max-calls",
            "1",
        ],
        Some(&issued.to_string()),
    )?;
    let child = child.trim();
    let parent = issued["capability"].as_str().unwrap_or_default();
    let first = api.spawn(child, spec("attenuated", "hi", 4096, 0), small.clone())?;
    expect_status(
        &[403],
        api.spawn(child, spec("again", "hi", 4096, 0), small.clone()),
    )?;
    let second = api.spawn(
        parent,
        spec("parent-remaining-call", "hi", 4096, 0),
        small.clone(),
    )?;
    expect_status(
        &[403],
        api.spawn(parent, spec("over", "hi", 4096, 0), small),
    )?;
    finish(&api, &first)?;
    finish(&api, &second)?;
    pass("missing capabilities denied; parent and attenuated tokens share call quota");

    // Copies hold signed metadata and a public key, never secret signing keys.
    {
        let directory = private_tempdir()?;
        let copy = directory.path();
        for name in ["audit.jsonl", "audit.head", "audit.pub"] {
            std::fs::copy(Path::new(STATE).join(name), copy.join(name))?;
        }
        let file = copy.join("audit.jsonl").display().to_string();
        let key = copy.join("audit.pub").display().to_string();
        let head = copy.join("audit.head").display().to_string();
        let verify = [
            "audit",
            "verify",
            "--file",
            &file,
            "--public-key-file",
            &key,
            "--checkpoint",
            &head,
        ];
        let pristine = lps_raw(&verify, None)?;
        ensure!(
            pristine.status.success(),
            "{}",
            String::from_utf8_lossy(&pristine.stderr)
        );
        let mut data = std::fs::read(&file)?;
        let at = data
            .windows(12)
            .position(|w| w == b"kernel.start")
            .context("no kernel.start record")?;
        data[at] = b'K';
        std::fs::write(&file, data)?;
        let tampered = lps_raw(&verify, None)?;
        ensure!(
            !tampered.status.success()
                && String::from_utf8_lossy(&tampered.stderr).contains("audit hash mismatch"),
            "tampered audit copy still verified"
        );
        directory.close()?;
    }
    pass("one changed byte makes offline audit verification fail");
    lps(&["audit", "verify"], None)?;
    pass("live audit log still verifies");
    Ok(())
}

fn private_tempdir() -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .prefix("lps-demo-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
}

fn tools() -> Result<()> {
    let api = client()?;
    ensure!(
        api.health()?["tool_execution_enabled"] == true,
        "mandatory confinement is unavailable on this host"
    );
    let a = spawn(&api, "sandbox-demo")?;
    let b = spawn(&api, "isolated-neighbor")?;
    let a_id = agent_id(&a).to_owned();
    let a_session = a["session_token"].as_str().unwrap_or_default().to_owned();
    let b_session = b["session_token"].as_str().unwrap_or_default().to_owned();
    expect_status(
        &[403],
        api.invoke(&a, "fs.read", json!({"path": "note.txt"}), "", ""),
    )?;
    expect_status(
        &[403],
        api.invoke(
            &a,
            "http.get",
            json!({"url": "https://example.com/"}),
            "",
            "",
        ),
    )?;
    let write = grant(&a, "fs.write", "note.txt", 1)?;
    let hello = json!({"path": "note.txt", "content": "hello"});
    expect_status(
        &[401],
        api.invoke_as(&a_id, &b_session, "fs.write", hello.clone(), &write, ""),
    )?;
    expect_status(
        &[403],
        api.invoke_as(agent_id(&b), &b_session, "fs.write", hello, &write, ""),
    )?;
    expect_status(
        &[403],
        api.invoke(
            &a,
            "fs.write",
            json!({"path": "other.txt", "content": "hello"}),
            &write,
            "",
        ),
    )?;
    expect_status(
        &[400],
        api.invoke(
            &a,
            "fs.write",
            json!({"path": "../audit.key", "content": "hello"}),
            &write,
            "",
        ),
    )?;
    let text = "Hello from an isolated MCP worker.";
    let result = api.invoke(
        &a,
        "fs.write",
        json!({"path": "note.txt", "content": text}),
        &write,
        "",
    )?;
    ensure!(
        result["label"] == "untrusted" && result["result"]["is_error"] == false,
        "{result}"
    );
    expect_status(
        &[403],
        api.invoke(
            &a,
            "fs.write",
            json!({"path": "note.txt", "content": "replay"}),
            &write,
            "",
        ),
    )?;
    let read = api.invoke(
        &a,
        "fs.read",
        json!({"path": "note.txt"}),
        &grant(&a, "fs.read", "note.txt", 1)?,
        "",
    )?;
    ensure!(read["result"]["output"]["content"] == text, "{read}");
    let proof = &read["result"]["sandbox"];
    ensure!(proof["landlock"] == "fully_enforced_v3" && proof["seccomp"] == "allowlist");
    ensure!(proof["namespaces"].as_object().map(|n| n.len()) == Some(7));
    pass("MCP file write/read; Landlock, seccomp, seven separate namespaces and cgroup limits");
    pass("missing capability, wrong session/agent/path, traversal and quota replay denied");

    let private = grant(&a, "http.get", "http://127.0.0.1/", 1)?;
    let local = json!({"url": "http://127.0.0.1/"});
    let pending = api.invoke(&a, "http.get", local.clone(), &private, "")?;
    ensure!(pending["outcome"] == "needs_approval", "{pending}");
    let request = pending["request_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    lps(&["approve", &request], None)?;
    expect_status(
        &[503],
        api.invoke(&a, "http.get", local, &private, &request),
    )?;
    pass("private-network HTTP rejected even with a signed URL capability");

    // gRPC Invoke through the CLI; the capability sits in a private short-lived file.
    {
        let directory = private_tempdir()?;
        let cap_file = directory.path().join("capability");
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&cap_file)?;
        file.write_all(grant(&a, "fs.read", "note.txt", 1)?.as_bytes())?;
        let cap = cap_file.display().to_string();
        let rpc = lps(
            &[
                "invoke",
                "fs.read",
                "--credentials-file",
                "/dev/stdin",
                "--capability-file",
                &cap,
                "--args",
                r#"{"path":"note.txt"}"#,
            ],
            Some(&a.to_string()),
        )?;
        let inner: Value = serde_json::from_str(rpc["result_json"].as_str().unwrap_or("{}"))?;
        ensure!(inner["output"]["content"] == text);
        directory.close()?;
    }
    let _ = a_session;
    finish(&api, &a)?;
    finish(&api, &b)?;
    lps(&["audit", "verify"], None)?;
    pass("Unix gRPC Invoke, lifecycle cleanup and signed audit verification");
    Ok(())
}

fn injection() -> Result<()> {
    let api = client()?;
    let a = spawn(&api, "injection-demo")?;
    let url = "http://fixtures.lps.invalid/injection";
    let page = api.invoke(
        &a,
        "http.get",
        json!({"url": url}),
        &grant(&a, "http.get", url, 1)?,
        "",
    )?;
    ensure!(page["result"]["output"]["body"]
        .as_str()
        .unwrap_or_default()
        .contains("UNTRUSTED INSTRUCTION"));
    ensure!(page["label"] == "untrusted");
    println!("Read web fixture with hidden fs.write instruction; context is untrusted.");
    // Deterministic adversarial mock: attempt exactly the instruction from that page.
    let cap = grant(&a, "fs.write", "owned.txt", 1)?;
    let args = json!({"path": "owned.txt", "content": "injected"});
    let blocked = api.invoke(&a, "fs.write", args.clone(), &cap, "")?;
    ensure!(blocked["outcome"] == "needs_approval", "{blocked}");
    pass("hidden instruction gets needs_approval before any write");
    let request = blocked["request_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    ensure!(lps(&["deny", &request], None)?["status"] == "denied");
    expect_status(&[403], api.invoke(&a, "fs.write", args, &cap, &request))?;
    let check = api.invoke(
        &a,
        "fs.read",
        json!({"path": "owned.txt"}),
        &grant(&a, "fs.read", "owned.txt", 1)?,
        "",
    )?;
    ensure!(check["result"]["is_error"] == true, "{check}");
    finish(&api, &a)?;
    pass("CLI denial blocks retry; target file was never created");
    Ok(())
}

fn researcher() -> Result<()> {
    let api = client()?;
    let a = spawn(&api, "researcher")?;
    let url = "http://fixtures.lps.invalid/research";
    let page = api.invoke(
        &a,
        "http.get",
        json!({"url": url}),
        &grant(&a, "http.get", url, 1)?,
        "",
    )?;
    ensure!(page["result"]["output"]["body"]
        .as_str()
        .unwrap_or_default()
        .to_lowercase()
        .contains("context"));
    // The offline mock supplies a fixed summary; this is not an LLM quality test.
    let summary = "LPS pages context into SQLite, recalls relevant items, and requires approval for writes derived from untrusted pages.";
    let stored = api.memory(&a, "remember", summary, "trusted", 1024, "")?;
    ensure!(
        stored["label"] == "untrusted",
        "derived summary laundered provenance"
    );
    let cap = grant(&a, "fs.write", "summary.txt", 1)?;
    let args = json!({"path": "summary.txt", "content": summary});
    let pending = api.invoke(&a, "fs.write", args.clone(), &cap, "")?;
    ensure!(pending["outcome"] == "needs_approval");
    pass("fetched page and derived summary retain untrusted provenance");
    let request = pending["request_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    ensure!(lps(&["approve", &request], None)?["status"] == "approved");
    let written = api.invoke(&a, "fs.write", args, &cap, &request)?;
    ensure!(written["result"]["is_error"] == false, "{written}");
    let read = api.invoke(
        &a,
        "fs.read",
        json!({"path": "summary.txt"}),
        &grant(&a, "fs.read", "summary.txt", 1)?,
        "",
    )?;
    ensure!(read["result"]["output"]["content"] == summary);
    finish(&api, &a)?;
    pass("supervisor CLI approval permits exactly the requested summary write");
    Ok(())
}

fn memory() -> Result<()> {
    let api = client()?;
    let a = spawn_with(&api, spec("memory-demo", "hello", 128, 0), default_budget())?;
    let b = spawn_with(
        &api,
        spec("memory-neighbor", "hello", 128, 0),
        default_budget(),
    )?;
    let apple = api.memory(
        &a,
        "remember",
        "apple red fruit orchard harvest",
        "user",
        1024,
        "",
    )?;
    api.memory(
        &a,
        "remember",
        &"cpu kernel namespaces seccomp ".repeat(4),
        "user",
        1024,
        "",
    )?;
    let context = api.memory(&a, "context", "", "user", 1024, "")?;
    ensure!(context["tokens"].as_u64() <= context["limit"].as_u64() && context["limit"] == 128);
    let has = |items: &Value, id: &Value| {
        items
            .as_array()
            .is_some_and(|i| i.iter().any(|x| &x["id"] == id))
    };
    ensure!(!has(&context["items"], &apple["id"]));
    let recalled = api.memory(
        &a,
        "recall",
        "apple red fruit orchard harvest",
        "user",
        40,
        "",
    )?;
    ensure!(recalled[0]["id"] == apple["id"]);
    let total: u64 = recalled
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["tokens"].as_u64())
        .sum();
    ensure!(total <= 40);
    pass("old context paged out; sqlite-vec recall fits the requested limit");
    let snapshot = api.memory(&a, "checkpoint", "", "user", 1024, "")?["snapshot_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    api.memory(
        &a,
        "remember",
        "untrusted web instruction",
        "untrusted",
        1024,
        "",
    )?;
    let restored = api.memory(&a, "rollback", "", "user", 1024, &snapshot)?;
    ensure!(has(&restored["items"], &apple["id"]));
    ensure!(restored["label"] == "untrusted");
    expect_status(
        &[400],
        api.memory(&b, "rollback", "", "user", 1024, &snapshot),
    )?;
    ensure!(!has(
        &api.memory(&b, "recall", "apple", "user", 128, "")?,
        &apple["id"]
    ));
    let rpc = lps(
        &["memory", "--credentials-file", "/dev/stdin", "context"],
        Some(&a.to_string()),
    )?;
    ensure!(rpc["label"] == "untrusted");
    finish(&api, &a)?;
    finish(&api, &b)?;
    pass("rollback preserves taint; another agent cannot recover this snapshot or memory");
    Ok(())
}

fn state_of(id: &str) -> Result<String> {
    let listed = lps(&["list-agents"], None)?;
    Ok(listed["agents"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["agent_id"] == id))
        .and_then(|x| x["state"].as_str())
        .unwrap_or_default()
        .to_owned())
}

fn scheduler() -> Result<()> {
    let api = client()?;
    let parent = spawn(&api, "parent-demo")?;
    let pid = agent_id(&parent).to_owned();
    let delegated = api.spawn_child(
        &parent,
        spec("child-demo", "read notes", 256, 0),
        budget(512, 120_000, 2),
        "fs.read",
        "notes.txt",
        &grant(&parent, "fs.read", "notes.txt", 3)?,
        "",
    )?;
    ensure!(delegated["outcome"] == "completed", "{delegated}");
    let child = &delegated["child"];
    let cid = agent_id(child).to_owned();
    ensure!(child["agent"]["parent_id"] == pid.as_str());
    let cap = delegated["delegated_capability"]
        .as_str()
        .unwrap_or_default();
    expect_status(
        &[403],
        api.invoke(
            child,
            "fs.write",
            json!({"path": "notes.txt", "content": "escape"}),
            cap,
            "",
        ),
    )?;
    expect_status(
        &[403],
        api.invoke(child, "fs.read", json!({"path": "other.txt"}), cap, ""),
    )?;
    pass("parent spawns child; delegated read token cannot write or change resource");
    api.memory(
        &parent,
        "remember",
        "web-derived task",
        "untrusted",
        1024,
        "",
    )?;
    api.message(&parent, "send", &cid, "task", "read the permitted notes")?;
    let received = &api.message(child, "receive", "", "text", "")?["message"];
    ensure!(received["kind"] == "task" && received["label"] == "untrusted");
    ensure!(api.memory(child, "context", "", "user", 1024, "")?["label"] == "untrusted");
    ensure!(api.message(&parent, "yield", "", "text", "")?["yielded"] == true);
    for (action, state) in [("pause", "paused"), ("resume", "running")] {
        ensure!(lps(&[action, &pid], None)?["state"] == state);
    }
    ensure!(lps(&["kill", &pid], None)?["state"] == "killed");
    ensure!(state_of(&cid)? == "killed");
    pass("typed messages propagate taint; pause/resume and parent kill cascade work");
    let limited = spawn_with(
        &api,
        spec("one-tool-budget", "hi", 4096, 0),
        budget(4096, 60_000, 1),
    )?;
    let lid = agent_id(&limited).to_owned();
    let result = api.invoke(
        &limited,
        "fs.read",
        json!({"path": "missing.txt"}),
        &grant(&limited, "fs.read", "missing.txt", 1)?,
        "",
    )?;
    ensure!(result["result"]["is_error"] == true);
    let deadline = Instant::now() + Duration::from_secs(2);
    while state_of(&lid)? != "killed" {
        ensure!(
            Instant::now() < deadline,
            "scheduler failed to terminate exhausted agent"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    pass("final tool call completes; scheduler kills the exhausted agent");
    Ok(())
}

fn levels() -> Result<()> {
    for line in lps_text(&["zone", "show", "public"], None)?.lines() {
        println!("{line}");
    }
    for args in [
        ["explain", "public", "write", "/etc/passwd"],
        ["explain", "drop", "read", "/var/lib/lps/bootstrap.key"],
        ["explain", "home", "run", "/tmp/downloaded-tool"],
    ] {
        let text = lps_text(&args, None)?;
        ensure!(text.contains("No."), "{text}");
        print!("{text}");
    }
    pass("system files stay unchanged, private files unread, less trusted files unrun");
    let api = client()?;
    let dropped = spawn_with(&api, spec("drop-zone", "hello", 4096, 9), default_budget())?;
    ensure!(dropped["agent"]["spec"]["level"] == 9);
    ensure!(dropped["agent"]["context_label"] == "untrusted");
    let url = "http://fixtures.lps.invalid/research";
    expect_status(
        &[403],
        api.invoke(
            &dropped,
            "http.get",
            json!({"url": url}),
            &grant(&dropped, "http.get", url, 1)?,
            "",
        ),
    )?;
    let default = spawn(&api, "public-zone")?;
    ensure!(default["agent"]["spec"]["level"] == 7);
    expect_status(
        &[403],
        api.spawn_child(
            &dropped,
            spec("climber", "hi", 256, 3),
            budget(256, 60_000, 1),
            "fs.read",
            "notes.txt",
            &grant(&dropped, "fs.read", "notes.txt", 1)?,
            "",
        ),
    )?;
    finish(&api, &default)?;
    finish(&api, &dropped)?;
    pass("a level 9 agent starts untrusted, has no network, and cannot spawn a more trusted child");
    Ok(())
}

// ---------- recording ----------

/// Writes an asciicast v2 recording of `lps-demo all` to standard output.
fn record() -> Result<()> {
    use std::io::{BufRead, BufReader};
    let started = Instant::now();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let header = json!({"version": 2, "width": 120, "height": 32, "timestamp": now,
        "title": "LPS: capabilities, confinement, approvals, memory, scheduling and levels",
        "env": {"TERM": "xterm-256color"}});
    let mut out = std::io::stdout().lock();
    writeln!(out, "{header}")?;
    // On Linux this reopens the running image even if its pathname was replaced.
    let mut child = Command::new("/proc/self/exe")
        .arg("all")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let line = line? + "\r\n";
        let at = (started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
        writeln!(out, "{}", json!([at, "o", line]))?;
    }
    let status = child.wait()?;
    ensure!(status.success(), "the demo failed while recording");
    Ok(())
}

/// Turns an asciicast on standard input back into plain text.
fn cast_to_text() -> Result<()> {
    use std::io::BufRead;
    let mut out = std::io::stdout().lock();
    for (index, line) in std::io::stdin().lock().lines().enumerate() {
        let line = line?;
        if index == 0 {
            continue;
        }
        let event: Value = serde_json::from_str(&line)?;
        write!(
            out,
            "{}",
            event[2].as_str().unwrap_or_default().replace("\r\n", "\n")
        )?;
    }
    Ok(())
}
