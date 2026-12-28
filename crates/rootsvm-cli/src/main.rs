use clap::{Args, Parser, Subcommand};
use rootsvm_audit::elf::analyze_elf;
use rootsvm_audit::lean::DEFAULT_LEAN_API_URL;
use rootsvm_audit::report::{render, render_elf, render_verify_build, Format};
use rootsvm_audit::rpc::DEFAULT_RPC_URL;
use rootsvm_audit::{AuditOptions, AuditReport, Auditor, Manifest, ProgramTarget, Pubkey};
use rootsvm_lang::{check_source, compile_source};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "rootsvm",
    version,
    about = "Read-only audit, sBPF ELF analysis, build verification, and .rsvm compiler for Solana programs."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Audit deployed Solana programs, mints, sBPF ELFs, and Lean Client receipts.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Analyze an sBPF ELF from a local .so file or an on-chain Solana program address.
    Elf(ElfArgs),
    /// Compare a local .so build artifact against an on-chain Solana program's ProgramData.
    VerifyBuild(VerifyBuildArgs),
    /// Compile a RootSVM (.rsvm) source file into a minimal sBPF ELF, Lean 4 proofs, and a receipt.
    Compile(CompileArgs),
}

#[derive(Args, Clone)]
struct CommonArgs {
    /// Solana JSON-RPC endpoint (finalized commitment).
    #[arg(long, default_value = DEFAULT_RPC_URL)]
    rpc: String,
    /// Lean Client API base URL.
    #[arg(long, default_value = DEFAULT_LEAN_API_URL)]
    lean_api: String,
    /// Skip Lean Client receipt lookups.
    #[arg(long)]
    skip_lean: bool,
    /// Check published verified-build hashes from OtterSec solana-verify and Lean Client receipts.
    #[arg(long)]
    check_verified_build: bool,
    /// OtterSec verified programs API base URL.
    #[arg(long, default_value = rootsvm_audit::verified_build::DEFAULT_OSEC_API_URL)]
    osec_api: String,
    /// Output format: markdown or json.
    #[arg(long, default_value = "markdown")]
    format: String,
    /// Write the report to a file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Audit a single deployed program.
    Program(ProgramArgs),
    /// Audit several programs side by side.
    Compare(CompareArgs),
    /// Audit every program and mint listed in a JSON manifest.
    Manifest(ManifestArgs),
    /// Audit a Lean Client round by id or from a local manifest file.
    Round(RoundArgs),
}

#[derive(Args)]
struct ProgramArgs {
    /// Base58 program address.
    program: String,
    /// Optional human-readable label.
    #[arg(long)]
    name: Option<String>,
    /// Expected SHA-256 of the ProgramData ELF (compared against padded and stripped digests).
    #[arg(long)]
    expected_hash: Option<String>,
    /// SPL Token or Token-2022 mint address to check alongside the program (repeatable).
    #[arg(long)]
    mint: Vec<String>,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Args)]
struct CompareArgs {
    /// Base58 program addresses to compare.
    #[arg(required = true)]
    programs: Vec<String>,
    /// Expected SHA-256 to compare against each program.
    #[arg(long)]
    expected_hash: Option<String>,
    /// SPL Token or Token-2022 mint address to check alongside every program (repeatable).
    #[arg(long)]
    mint: Vec<String>,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Args)]
struct ManifestArgs {
    /// Path to a JSON manifest file.
    file: PathBuf,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Args)]
struct RoundArgs {
    /// Lean Client round id (for example: percolator-r17) or path to a local JSON manifest.
    target: String,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Args)]
struct ElfArgs {
    /// Local .so file path or base58 Solana program address.
    target: String,
    /// Solana JSON-RPC endpoint (used when target is a program address).
    #[arg(long, default_value = DEFAULT_RPC_URL)]
    rpc: String,
    /// Output format: markdown or json.
    #[arg(long, default_value = "markdown")]
    format: String,
    /// Write the report to a file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Args)]
struct VerifyBuildArgs {
    /// Base58 Solana program address.
    program: String,
    /// Path to the local .so build artifact.
    local_so: PathBuf,
    /// Solana JSON-RPC endpoint (finalized commitment).
    #[arg(long, default_value = DEFAULT_RPC_URL)]
    rpc: String,
    /// Lean Client API base URL.
    #[arg(long, default_value = DEFAULT_LEAN_API_URL)]
    lean_api: String,
    /// Skip Lean Client receipt lookups.
    #[arg(long)]
    skip_lean: bool,
    /// Output format: markdown or json.
    #[arg(long, default_value = "markdown")]
    format: String,
    /// Write the report to a file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Args)]
struct CompileArgs {
    /// Path to the input .rsvm source file.
    input: PathBuf,
    /// Directory where <name>.so, <name>.lean, and <name>.receipt.json are written.
    #[arg(long, default_value = ".")]
    out_dir: PathBuf,
    /// Parse and run static security/type checks without writing output files.
    #[arg(long)]
    check_only: bool,
}

fn options(common: &CommonArgs, manifest: Option<&Manifest>) -> AuditOptions {
    let rpc_url = if common.rpc != DEFAULT_RPC_URL {
        common.rpc.clone()
    } else {
        manifest
            .and_then(|m| m.rpc_url.clone())
            .unwrap_or_else(|| common.rpc.clone())
    };
    let lean_api_url = if common.lean_api != DEFAULT_LEAN_API_URL {
        common.lean_api.clone()
    } else {
        manifest
            .and_then(|m| m.lean_api_url.clone())
            .unwrap_or_else(|| common.lean_api.clone())
    };
    AuditOptions {
        rpc_url,
        lean_api_url,
        skip_lean: common.skip_lean,
        check_verified_build: common.check_verified_build,
        osec_api_url: common.osec_api.clone(),
    }
}

fn write_output(rendered: &str, output: Option<&Path>) -> Result<(), String> {
    match output {
        Some(path) => fs::write(path, rendered)
            .map_err(|e| format!("failed to write {}: {e}", path.display())),
        None => {
            print!("{rendered}");
            Ok(())
        }
    }
}

fn emit(report: &AuditReport, common: &CommonArgs) -> Result<(), String> {
    let format = Format::parse(&common.format)?;
    let rendered = render(report, format);
    write_output(&rendered, common.output.as_deref())
}

fn load_manifest(path: &Path) -> Result<Manifest, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    serde_json::from_str(&text)
        .map_err(|e| format!("failed to parse manifest {}: {e}", path.display()))
}

fn run_manifest(manifest: Manifest, common: &CommonArgs) -> Result<(), String> {
    if manifest.programs.is_empty() {
        return Err("manifest lists no programs".into());
    }
    let auditor = Auditor::new(&options(common, Some(&manifest)));
    let report = auditor
        .audit_all(
            manifest.name.clone(),
            manifest.round.clone(),
            &manifest.programs,
            &manifest.mints,
        )
        .map_err(|e| e.to_string())?;
    emit(&report, common)
}

fn run_elf(args: &ElfArgs) -> Result<(), String> {
    let format = Format::parse(&args.format)?;
    let path = Path::new(&args.target);
    let analysis = if path.is_file() {
        let bytes =
            fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        analyze_elf(&bytes, path.display().to_string(), None, None).map_err(|e| e.to_string())?
    } else if let Ok(program) = Pubkey::parse(&args.target) {
        let auditor = Auditor::new(&AuditOptions {
            rpc_url: args.rpc.clone(),
            lean_api_url: DEFAULT_LEAN_API_URL.into(),
            skip_lean: true,
            check_verified_build: false,
            osec_api_url: rootsvm_audit::verified_build::DEFAULT_OSEC_API_URL.into(),
        });
        auditor
            .inspect_onchain_elf(&program)
            .map_err(|e| e.to_string())?
    } else {
        return Err(format!(
            "target '{}' is neither an existing file nor a valid base58 Solana program address",
            args.target
        ));
    };
    let rendered = render_elf(&analysis, format);
    write_output(&rendered, args.output.as_deref())
}

fn run_verify_build(args: &VerifyBuildArgs) -> Result<(), String> {
    let format = Format::parse(&args.format)?;
    let program = Pubkey::parse(&args.program)?;
    let auditor = Auditor::new(&AuditOptions {
        rpc_url: args.rpc.clone(),
        lean_api_url: args.lean_api.clone(),
        skip_lean: args.skip_lean,
        check_verified_build: false,
        osec_api_url: rootsvm_audit::verified_build::DEFAULT_OSEC_API_URL.into(),
    });
    let report = auditor
        .verify_build(&program, &args.local_so)
        .map_err(|e| e.to_string())?;
    let rendered = render_verify_build(&report, format);
    write_output(&rendered, args.output.as_deref())
}

fn run_compile(args: &CompileArgs) -> Result<(), String> {
    let src = fs::read_to_string(&args.input)
        .map_err(|e| format!("failed to read {}: {e}", args.input.display()))?;

    if args.check_only {
        let checked = check_source(&src).map_err(|e| e.to_string())?;
        let syscalls = if checked.declared_syscalls.is_empty() {
            "none".to_string()
        } else {
            checked.declared_syscalls.join(", ")
        };
        println!(
            "check ok: {} (sbpf {}, {} account(s), {} instruction(s), syscalls: {})",
            checked.program.name,
            checked.program.sbpf_version.label(),
            checked.program.accounts.len(),
            checked.program.instructions.len(),
            syscalls
        );
        return Ok(());
    }

    let output = compile_source(&src).map_err(|e| e.to_string())?;
    fs::create_dir_all(&args.out_dir).map_err(|e| {
        format!(
            "failed to create output directory {}: {e}",
            args.out_dir.display()
        )
    })?;

    let name = &output.receipt.program_name;
    let so_path = args.out_dir.join(format!("{name}.so"));
    let lean_path = args.out_dir.join(format!("{name}.lean"));
    let receipt_path = args.out_dir.join(format!("{name}.receipt.json"));

    fs::write(&so_path, &output.elf_bytes)
        .map_err(|e| format!("failed to write {}: {e}", so_path.display()))?;
    fs::write(&lean_path, &output.lean_source)
        .map_err(|e| format!("failed to write {}: {e}", lean_path.display()))?;
    let receipt_json = serde_json::to_string_pretty(&output.receipt)
        .map_err(|e| format!("failed to serialize receipt: {e}"))?;
    fs::write(&receipt_path, format!("{receipt_json}\n"))
        .map_err(|e| format!("failed to write {}: {e}", receipt_path.display()))?;

    let analysis = analyze_elf(&output.elf_bytes, so_path.display().to_string(), None, None)
        .map_err(|e| format!("ELF self-check failed: {e}"))?;

    let syscalls_list: Vec<String> = analysis
        .syscalls
        .iter()
        .map(|s| s.name.clone().unwrap_or_else(|| s.hash.clone()))
        .collect();
    let syscalls_str = if syscalls_list.is_empty() {
        "none".to_string()
    } else {
        syscalls_list.join(", ")
    };
    let panic_count = analysis
        .syscalls
        .iter()
        .filter(|s| s.category == rootsvm_audit::syscalls::SyscallCategory::Panic)
        .count();

    println!("Program:      {}", output.receipt.program_name);
    println!("sBPF ISA:     {}", analysis.sbpf_version.label());
    println!(
        "ELF size:     {} bytes (.text {} bytes)",
        analysis.elf_bytes, analysis.text_bytes
    );
    println!("ELF SHA-256:  {}", output.receipt.elf_sha256);
    println!("Syscalls:     {}", syscalls_str);
    println!("Panic/abort:  {}", panic_count);
    println!("ELF output:   {}", so_path.display());
    println!("Lean output:  {}", lean_path.display());
    println!("Receipt:      {}", receipt_path.display());

    Ok(())
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Command::Audit { command } => match command {
            AuditCommand::Program(a) => {
                let auditor = Auditor::new(&options(&a.common, None));
                let target = ProgramTarget {
                    name: a.name,
                    address: a.program,
                    expected_hash: a.expected_hash,
                    mints: a.mint,
                };
                let report = auditor
                    .audit_all(None, None, &[target], &[])
                    .map_err(|e| e.to_string())?;
                emit(&report, &a.common)
            }
            AuditCommand::Compare(a) => {
                let auditor = Auditor::new(&options(&a.common, None));
                let targets: Vec<ProgramTarget> = a
                    .programs
                    .iter()
                    .map(|p| ProgramTarget {
                        address: p.clone(),
                        expected_hash: a.expected_hash.clone(),
                        ..Default::default()
                    })
                    .collect();
                let report = auditor
                    .audit_all(None, None, &targets, &a.mint)
                    .map_err(|e| e.to_string())?;
                emit(&report, &a.common)
            }
            AuditCommand::Manifest(a) => {
                let manifest = load_manifest(&a.file)?;
                run_manifest(manifest, &a.common)
            }
            AuditCommand::Round(a) => {
                let path = Path::new(&a.target);
                if path.is_file() {
                    let manifest = load_manifest(path)?;
                    run_manifest(manifest, &a.common)
                } else if a.target.ends_with(".json") {
                    Err(format!("manifest {} was not found", a.target))
                } else {
                    let auditor = Auditor::new(&options(&a.common, None));
                    let (name, targets) = auditor
                        .round_targets(&a.target)
                        .map_err(|e| e.to_string())?;
                    let report = auditor
                        .audit_all(Some(name), Some(a.target.clone()), &targets, &[])
                        .map_err(|e| e.to_string())?;
                    emit(&report, &a.common)
                }
            }
        },
        Command::Elf(a) => run_elf(&a),
        Command::VerifyBuild(a) => run_verify_build(&a),
        Command::Compile(a) => run_compile(&a),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
