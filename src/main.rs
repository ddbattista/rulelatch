use clap::{Args, Parser, Subcommand};
use ed25519_dalek::SigningKey;
use rulelatch::{
    MAX_REQUEST_BYTES, Runtime,
    contract::{
        ContractPaths, load_and_verify, read_contract_sources, sign_contract, verify_bytes,
    },
};
use serde_json::json;
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
#[command(
    name = "rulelatch-checker",
    version,
    about = "RuleLatch (experimental): signed Cedar contracts for agent tool calls"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// The operator's Ed25519 public key: a 32-byte file, or 64 hex characters.
/// Passing the hex form lets a host pin the key it read once at startup.
#[derive(Args)]
#[group(required = true, multiple = false)]
struct TrustRoot {
    /// Path to the 32-byte trusted public key file.
    #[arg(long)]
    trusted_key: Option<PathBuf>,
    /// Trusted public key as 64 hexadecimal characters.
    #[arg(long)]
    trusted_key_hex: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Create an unsigned contract template and a new operator keypair.
    Init,
    /// Create an operator keypair. Never overwrites existing keys.
    Keygen {
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Sign a contract with an explicit operator secret.
    Sign {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        secret_key: PathBuf,
    },
    /// Authenticate and strictly validate a contract.
    Verify {
        #[arg(long)]
        dir: PathBuf,
        #[command(flatten)]
        trust: TrustRoot,
    },
    /// Read one tool proposal from stdin; print one decision as JSON.
    ///
    /// Exit status 0 means allow. Any other status means deny. A deny prints
    /// {"decision":"deny","reason":...} on stdout and details on stderr.
    Check {
        #[arg(long)]
        dir: PathBuf,
        #[command(flatten)]
        trust: TrustRoot,
        #[arg(long)]
        principal: String,
    },
}

fn key_file(path: &Path) -> Result<[u8; 32], String> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(33).read_to_end(&mut bytes))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    bytes
        .try_into()
        .map_err(|_| format!("{}: key file must be exactly 32 bytes", path.display()))
}

fn key_hex(hex: &str) -> Result<[u8; 32], String> {
    let err = || "trusted key hex must be exactly 64 hexadecimal characters".to_string();
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(err());
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| err())?;
    }
    Ok(out)
}

impl TrustRoot {
    fn key(&self) -> Result<[u8; 32], String> {
        match (&self.trusted_key, &self.trusted_key_hex) {
            (Some(path), None) => key_file(path),
            (None, Some(hex)) => key_hex(hex),
            _ => Err("provide exactly one of --trusted-key or --trusted-key-hex".into()),
        }
    }
}

fn new_file(path: &Path, bytes: &[u8], secret: bool) -> Result<(), String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if secret { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = secret;
    options
        .open(path)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn keygen(out_dir: &Path) -> Result<(), String> {
    use getrandom::{SysRng, rand_core::UnwrapErr};
    fs::create_dir(out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
    // This is a safeguard against accidental Git staging, not access control.
    new_file(&out_dir.join(".gitignore"), b"/signing_key.bin\n", false)?;
    let signing = SigningKey::generate(&mut UnwrapErr(SysRng));
    new_file(&out_dir.join("signing_key.bin"), &signing.to_bytes(), true)?;
    new_file(
        &out_dir.join("trusted_pubkey.bin"),
        signing.verifying_key().as_bytes(),
        false,
    )?;
    eprintln!(
        "Keypair created in {}. signing_key.bin is only needed to sign: keep it offline and \
         never deploy it with the application. Deploy trusted_pubkey.bin read-only.",
        out_dir.display()
    );
    Ok(())
}

fn init() -> Result<(), String> {
    let contracts = Path::new("contracts");
    let keys = Path::new("keys");
    // Reject existing files, directories and dangling symlinks before writing.
    for path in [contracts, keys] {
        match fs::symlink_metadata(path) {
            Ok(_) => {
                return Err(format!(
                    "{} already exists; init requires a fresh workspace",
                    path.display()
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.to_string()),
        }
    }
    fs::create_dir(contracts).map_err(|e| e.to_string())?;
    new_file(
        &contracts.join("policy.cedar"),
        b"// Add reviewed permit rules here. No actions are permitted by default.\n",
        false,
    )?;
    new_file(
        &contracts.join("schema.cedarschema"),
        include_bytes!("../contracts/schema.cedarschema"),
        false,
    )?;
    keygen(keys)?;
    println!(
        "Created unsigned contracts/ and keys/. Review the schema and policy, then sign explicitly:"
    );
    println!("  rulelatch-checker sign --dir contracts --secret-key keys/signing_key.bin");
    println!("(From an installed wheel, `rulelatch` runs the same commands.)");
    println!("Move keys/signing_key.bin off the deployment host after signing.");
    Ok(())
}

fn deny(reason: &str, detail: &str) -> ExitCode {
    // The reason code is stable and coarse; the detail is for operators only.
    eprintln!("RuleLatch deny ({reason}): {detail}");
    println!("{}", json!({"decision": "deny", "reason": reason}));
    ExitCode::from(2)
}

fn check(dir: PathBuf, trust: &TrustRoot, principal: String) -> ExitCode {
    let runtime = match trust.key().and_then(|key| {
        Runtime::load(&ContractPaths::from_dir(dir), &key, principal).map_err(|e| e.to_string())
    }) {
        Ok(runtime) => runtime,
        Err(e) => return deny("config_error", &e),
    };
    let mut bytes = Vec::new();
    if let Err(e) = io::stdin()
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
    {
        return deny("invalid_request", &e.to_string());
    }
    let Ok(input) = std::str::from_utf8(&bytes) else {
        return deny("invalid_request", "request is not valid UTF-8");
    };
    match runtime.check(input) {
        Ok(()) => {
            println!("{}", json!({"decision": "allow"}));
            ExitCode::SUCCESS
        }
        Err(denial) => deny(denial.reason(), &denial.to_string()),
    }
}

fn run(cmd: Command) -> Result<ExitCode, String> {
    match cmd {
        Command::Init => init()?,
        Command::Keygen { out_dir } => keygen(&out_dir)?,
        Command::Sign { dir, secret_key } => {
            let paths = ContractPaths::from_dir(dir);
            let (policy, schema) = read_contract_sources(&paths).map_err(|e| e.to_string())?;
            let secret = key_file(&secret_key)?;
            let sig = sign_contract(&policy, &schema, &secret);
            let pubkey = SigningKey::from_bytes(&secret).verifying_key();
            verify_bytes(&policy, &schema, &sig, pubkey.as_bytes()).map_err(|e| e.to_string())?;
            fs::write(&paths.signature, sig).map_err(|e| e.to_string())?;
            println!("Contract signed and validated.");
        }
        Command::Verify { dir, trust } => {
            load_and_verify(&ContractPaths::from_dir(dir), &trust.key()?)
                .map_err(|e| e.to_string())?;
            println!("Contract verified.");
        }
        Command::Check {
            dir,
            trust,
            principal,
        } => return Ok(check(dir, &trust, principal)),
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("RuleLatch: {e}");
            ExitCode::FAILURE
        }
    }
}
