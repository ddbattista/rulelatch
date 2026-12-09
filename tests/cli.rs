//! Black-box tests of the `rulelatch-checker` executable.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_rulelatch-checker");
const GOOD: &str =
    r#"{"tool":"send_email","arguments":{"recipient":"alice@example.com","subject":"report"}}"#;

struct Workspace(PathBuf);

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn workspace() -> Workspace {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "rulelatch-cli-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir(&dir).unwrap();
    Workspace(dir)
}

fn run(args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    // A checker that exits early may close stdin; ignore that write error.
    let _ = input.write_all(stdin.as_bytes());
    drop(input);
    child.wait_with_output().unwrap()
}

fn p(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Signed copy of the example contract plus a fresh keypair.
fn signed(ws: &Workspace) -> (PathBuf, PathBuf) {
    let contract = ws.0.join("contract");
    let keys = ws.0.join("keys");
    std::fs::create_dir(&contract).unwrap();
    for name in ["policy.cedar", "schema.cedarschema"] {
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("contracts")
                .join(name),
            contract.join(name),
        )
        .unwrap();
    }
    assert!(run(&["keygen", "--out-dir", p(&keys)], "").status.success());
    let sk = keys.join("signing_key.bin");
    let out = run(&["sign", "--dir", p(&contract), "--secret-key", p(&sk)], "");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    (contract, keys.join("trusted_pubkey.bin"))
}

fn hex(path: &Path) -> String {
    std::fs::read(path)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn check(contract: &Path, trust: [&str; 2], principal: &str, input: &str) -> (i32, String, String) {
    let out = run(
        &[
            "check",
            "--dir",
            p(contract),
            trust[0],
            trust[1],
            "--principal",
            principal,
        ],
        input,
    );
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).unwrap().trim().to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn allow_and_deny_with_reasons() {
    let ws = workspace();
    let (contract, pubkey) = signed(&ws);
    let trust = ["--trusted-key", p(&pubkey)];
    assert_eq!(
        check(&contract, trust, "agent", GOOD),
        (0, r#"{"decision":"allow"}"#.into(), String::new())
    );
    let (code, out, err) = check(&contract, trust, "agent", &GOOD.replace("alice@", "eve@"));
    assert_eq!(code, 2);
    assert_eq!(out, r#"{"decision":"deny","reason":"no_matching_permit"}"#);
    assert!(err.contains("RuleLatch deny (no_matching_permit)"), "{err}");
    let dup = r#"{"tool":"send_email","arguments":{"recipient":"eve@x","recipient":"alice@example.com","subject":"s"}}"#;
    let (code, out, err) = check(&contract, trust, "agent", dup);
    assert_eq!(
        (code, out.as_str()),
        (2, r#"{"decision":"deny","reason":"invalid_request"}"#)
    );
    assert!(err.contains("duplicate object key"), "{err}");
    let (code, out, _) = check(&contract, trust, "agent", &" ".repeat(300 * 1024));
    assert_eq!(
        (code, out.as_str()),
        (2, r#"{"decision":"deny","reason":"invalid_request"}"#)
    );
}

#[test]
fn hex_trust_root_is_equivalent_and_exclusive() {
    let ws = workspace();
    let (contract, pubkey) = signed(&ws);
    let key = hex(&pubkey);
    assert_eq!(
        check(&contract, ["--trusted-key-hex", &key], "agent", GOOD).0,
        0
    );
    let out = run(
        &["verify", "--dir", p(&contract), "--trusted-key-hex", &key],
        "",
    );
    assert!(out.status.success());
    // Another key, malformed hex, and both or neither trust options all fail.
    let other = "ab".repeat(32);
    let (code, out, _) = check(&contract, ["--trusted-key-hex", &other], "agent", GOOD);
    assert_eq!(
        (code, out.as_str()),
        (2, r#"{"decision":"deny","reason":"config_error"}"#)
    );
    let (code, _, err) = check(&contract, ["--trusted-key-hex", "zz"], "agent", GOOD);
    assert!(code == 2 && err.contains("64 hexadecimal"), "{err}");
    let both = run(
        &[
            "check",
            "--dir",
            p(&contract),
            "--trusted-key",
            p(&pubkey),
            "--trusted-key-hex",
            &key,
            "--principal",
            "agent",
        ],
        GOOD,
    );
    assert!(!both.status.success() && both.stdout.is_empty());
    let neither = run(
        &["check", "--dir", p(&contract), "--principal", "agent"],
        GOOD,
    );
    assert!(!neither.status.success() && neither.stdout.is_empty());
}

#[test]
fn configuration_errors_are_reported_and_deny() {
    let ws = workspace();
    let (contract, pubkey) = signed(&ws);
    let missing = ws.0.join("missing.bin");
    let (code, out, err) = check(&contract, ["--trusted-key", p(&missing)], "agent", GOOD);
    assert_eq!(
        (code, out.as_str()),
        (2, r#"{"decision":"deny","reason":"config_error"}"#)
    );
    assert!(err.contains("missing.bin"), "{err}");
    let (code, out, err) = check(&contract, ["--trusted-key", p(&pubkey)], "bad name", GOOD);
    assert_eq!(
        (code, out.as_str()),
        (2, r#"{"decision":"deny","reason":"config_error"}"#)
    );
    assert!(err.contains("invalid principal"), "{err}");
    // A trailing newline makes a 65-byte signature: clear message, no allow.
    let sig = contract.join("policy.sig");
    let mut bytes = std::fs::read(&sig).unwrap();
    bytes.push(b'\n');
    std::fs::write(&sig, bytes).unwrap();
    let (code, _, err) = check(&contract, ["--trusted-key", p(&pubkey)], "agent", GOOD);
    assert!(code == 2 && err.contains("exactly 64 bytes"), "{err}");
}

#[test]
fn sign_rejects_unsupported_schema() {
    let ws = workspace();
    let (contract, _) = signed(&ws);
    std::fs::write(
        contract.join("schema.cedarschema"),
        r#"namespace App { entity Agent; entity Resource; action "go" appliesTo { principal: Agent, resource: Resource }; }"#,
    )
    .unwrap();
    std::fs::write(
        contract.join("policy.cedar"),
        "permit(principal, action, resource);",
    )
    .unwrap();
    let sk = ws.0.join("keys/signing_key.bin");
    let out = run(&["sign", "--dir", p(&contract), "--secret-key", p(&sk)], "");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unsupported schema feature"));
}
