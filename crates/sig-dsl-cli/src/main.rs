mod mcp;

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};
use sig_dsl_core::human::{render_human, render_human_from_wire};
use sig_dsl_core::model::SchemaKind;
use sig_dsl_core::normalize::{content_digest, to_canonical_json};
use sig_dsl_core::parse::parse_strict_json;
use sig_dsl_core::read::{eval_read, parse_read};
use sig_dsl_core::receipt::{
    resolve_external_key, sign_receipt, verify_receipt, Receipt,
};
use sig_dsl_core::schema::schema_json_for;
use sig_dsl_core::wire::{decode_sig_text, decode_wire, encode_sig_text, encode_wire, encoding_id};
use sig_dsl_core::{check_json, compile_json};
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "sig-dsl",
    version,
    about = "Declarative JSON micro-DSL compiler with 3-stage refusal, SIG dual-render wire codec, and external-key HMAC receipts"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum WireFormat {
    Binary,
    Hex,
    SigText,
}

#[derive(Clone, Copy, ValueEnum)]
enum RenderInput {
    Json,
    Wire,
    Hex,
    SigText,
}

#[derive(Clone, Copy, ValueEnum)]
enum SchemaTarget {
    WakeGate,
    Handoff,
    PeerHandoff,
    ToolPolicy,
}

#[derive(Subcommand)]
enum Commands {
    /// Validate a JSON document through Parse -> Schema -> Semantic stages
    Check {
        /// Path to JSON document (`-` for stdin)
        input: String,
    },
    /// Normalize a valid JSON document and emit canonical JSON or its SHA-256 digest
    Normalize {
        /// Path to JSON document (`-` for stdin)
        input: String,
        /// Pretty-print canonical JSON
        #[arg(long)]
        pretty: bool,
        /// Print only the `dsl-normalized/1` SHA-256 hex digest
        #[arg(long)]
        digest_only: bool,
    },
    /// Compile a valid JSON document into compact wire bytes or SIG v7 compact text
    Encode {
        /// Path to JSON document (`-` for stdin)
        input: String,
        /// Output format: binary (raw SDSL bytes), hex, or sig-text
        #[arg(long, value_enum, default_value_t = WireFormat::Hex)]
        format: WireFormat,
        /// Output file path (writes stdout if omitted)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Decode a wire frame or SIG v7 text packet back to canonical JSON
    Decode {
        /// Path to wire/hex/sig-text input (`-` for stdin)
        input: String,
        /// Input format: binary, hex, or sig-text
        #[arg(long, value_enum, default_value_t = WireFormat::Hex)]
        format: WireFormat,
        /// Pretty-print decoded canonical JSON
        #[arg(long)]
        pretty: bool,
    },
    /// Render deterministic lossless Markdown directly from decoded wire bytes (or compiled JSON)
    RenderHuman {
        /// Path to input (`-` for stdin)
        input: String,
        /// Input representation
        #[arg(long, value_enum, default_value_t = RenderInput::Json)]
        from: RenderInput,
    },
    /// Safely parse and evaluate a bounded non-executable read expression against JSON data
    EvalRead {
        /// Bounded read path (e.g. `payload.items[0].score` or `payload.tags.len()`)
        expr: String,
        /// Path to context JSON file (`-` for stdin)
        #[arg(long)]
        data: String,
    },
    /// Sign or verify external-key HMAC-SHA256 receipts
    Receipt {
        #[command(subcommand)]
        action: ReceiptCmd,
    },
    /// Print the formal JSON Schema for a supported DSL schema
    Schema {
        #[arg(value_enum)]
        target: SchemaTarget,
    },
    /// Report size/byte comparison across JSON, canonical JSON, SIG v7 text, SDSL binary wire, and human Markdown
    Stats {
        /// Path to valid JSON document (`-` for stdin)
        input: String,
        /// Optional path to equivalent English prose text for comparison
        #[arg(long)]
        prose: Option<PathBuf>,
    },
    /// Run a deterministic line-delimited JSON-RPC 2.0 MCP server over stdio
    Mcp,
}

#[derive(Subcommand)]
enum ReceiptCmd {
    /// Compile source JSON, optionally write binary wire file, and sign `receipt.json`
    Sign {
        /// Path to source JSON document
        source: PathBuf,
        /// Optional path to write compiled `.sdsl` binary wire frame
        #[arg(long)]
        wire: Option<PathBuf>,
        /// Optional path to write `receipt.json` (prints to stdout if omitted)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// External HMAC key file path (must be outside project root with 0600 permissions)
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// Verify `receipt.json` fail-closed against source JSON, optional wire file, and external HMAC key
    Verify {
        /// Path to `receipt.json`
        receipt: PathBuf,
        /// Path to source JSON document
        #[arg(long)]
        source: PathBuf,
        /// Optional path to `.sdsl` binary wire frame
        #[arg(long)]
        wire: Option<PathBuf>,
        /// External HMAC key file path (must be outside project root with 0600 permissions)
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
}

fn read_text_input(spec: &str) -> Result<String, String> {
    if spec == "-" {
        let mut s = String::new();
        io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("failed reading stdin: {e}"))?;
        Ok(s)
    } else {
        fs::read_to_string(spec).map_err(|e| format!("failed reading `{spec}`: {e}"))
    }
}

fn read_bytes_input(spec: &str) -> Result<Vec<u8>, String> {
    if spec == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed reading stdin: {e}"))?;
        Ok(buf)
    } else {
        fs::read(spec).map_err(|e| format!("failed reading `{spec}`: {e}"))
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Check { input } => {
            let text = read_text_input(&input)?;
            let outcome = check_json(&text);
            println!("{}", serde_json::to_string_pretty(&outcome).unwrap());
            Ok(if outcome.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Commands::Normalize {
            input,
            pretty,
            digest_only,
        } => {
            let text = read_text_input(&input)?;
            match compile_json(&text) {
                Ok(doc) => {
                    if digest_only {
                        println!("{}", content_digest(&doc));
                    } else {
                        let canon = to_canonical_json(&doc);
                        let out = if pretty {
                            serde_json::to_string_pretty(&canon).unwrap()
                        } else {
                            serde_json::to_string(&canon).unwrap()
                        };
                        println!("{out}");
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(outcome) => {
                    eprintln!("{}", serde_json::to_string_pretty(&outcome).unwrap());
                    Ok(ExitCode::from(1))
                }
            }
        }
        Commands::Encode {
            input,
            format,
            output,
        } => {
            let text = read_text_input(&input)?;
            let doc = match compile_json(&text) {
                Ok(d) => d,
                Err(outcome) => {
                    eprintln!("{}", serde_json::to_string_pretty(&outcome).unwrap());
                    return Ok(ExitCode::from(1));
                }
            };
            let bytes: Vec<u8> = match format {
                WireFormat::Binary => encode_wire(&doc),
                WireFormat::Hex => format!("{}\n", hex::encode(encode_wire(&doc))).into_bytes(),
                WireFormat::SigText => {
                    let pkt = encode_sig_text(&doc);
                    format!("{}\n", serde_json::to_string(&pkt).unwrap()).into_bytes()
                }
            };
            if let Some(out_path) = output {
                fs::write(&out_path, &bytes)
                    .map_err(|e| format!("failed writing `{}`: {e}", out_path.display()))?;
            } else {
                io::stdout()
                    .write_all(&bytes)
                    .map_err(|e| format!("failed writing stdout: {e}"))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Decode {
            input,
            format,
            pretty,
        } => {
            let doc = match format {
                WireFormat::Binary => {
                    let raw = read_bytes_input(&input)?;
                    decode_wire(&raw).map_err(|e| e.to_string())?
                }
                WireFormat::Hex => {
                    let text = read_text_input(&input)?;
                    let raw = hex::decode(text.trim())
                        .map_err(|e| format!("invalid hex wire input: {e}"))?;
                    decode_wire(&raw).map_err(|e| e.to_string())?
                }
                WireFormat::SigText => {
                    let text = read_text_input(&input)?;
                    let val: Value = serde_json::from_str(&text)
                        .map_err(|e| format!("invalid JSON SIG packet: {e}"))?;
                    decode_sig_text(&val).map_err(|e| e.to_string())?
                }
            };
            let canon = to_canonical_json(&doc);
            let out = if pretty {
                serde_json::to_string_pretty(&canon).unwrap()
            } else {
                serde_json::to_string(&canon).unwrap()
            };
            println!("{out}");
            Ok(ExitCode::SUCCESS)
        }
        Commands::RenderHuman { input, from } => {
            let rendered = match from {
                RenderInput::Json => {
                    let text = read_text_input(&input)?;
                    let doc = match compile_json(&text) {
                        Ok(d) => d,
                        Err(outcome) => {
                            eprintln!("{}", serde_json::to_string_pretty(&outcome).unwrap());
                            return Ok(ExitCode::from(1));
                        }
                    };
                    // Round-trip through binary wire so human projection is always derived from wire bytes.
                    let wire = encode_wire(&doc);
                    render_human_from_wire(&wire).map_err(|e| e.to_string())?
                }
                RenderInput::Wire => {
                    let raw = read_bytes_input(&input)?;
                    render_human_from_wire(&raw).map_err(|e| e.to_string())?
                }
                RenderInput::Hex => {
                    let text = read_text_input(&input)?;
                    let raw = hex::decode(text.trim())
                        .map_err(|e| format!("invalid hex wire input: {e}"))?;
                    render_human_from_wire(&raw).map_err(|e| e.to_string())?
                }
                RenderInput::SigText => {
                    let text = read_text_input(&input)?;
                    let val: Value = serde_json::from_str(&text)
                        .map_err(|e| format!("invalid JSON SIG packet: {e}"))?;
                    let doc = decode_sig_text(&val).map_err(|e| e.to_string())?;
                    render_human(&doc)
                }
            };
            print!("{rendered}");
            Ok(ExitCode::SUCCESS)
        }
        Commands::EvalRead { expr, data } => {
            let parsed = match parse_read(&expr, "/expr") {
                Ok(p) => p,
                Err(diag) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": false,
                            "diagnostic": diag
                        }))
                        .unwrap()
                    );
                    return Ok(ExitCode::from(1));
                }
            };
            let data_text = read_text_input(&data)?;
            let ctx = match parse_strict_json(&data_text) {
                Ok(v) => v,
                Err(diag) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": false,
                            "diagnostic": diag
                        }))
                        .unwrap()
                    );
                    return Ok(ExitCode::from(1));
                }
            };
            let val = eval_read(&parsed, &ctx);
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "path": parsed.to_string(),
                    "found": val.is_some(),
                    "value": val
                }))
                .unwrap()
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Receipt { action } => {
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            match action {
                ReceiptCmd::Sign {
                    source,
                    wire,
                    output,
                    key_file,
                } => {
                    let key = resolve_external_key(key_file.as_deref(), &cwd)
                        .map_err(|e| e.to_string())?;
                    let src = fs::read_to_string(&source)
                        .map_err(|e| format!("failed reading `{}`: {e}", source.display()))?;
                    let (receipt, wire_bytes) =
                        sign_receipt(&src, &key).map_err(|e| e.to_string())?;
                    if let Some(wpath) = wire {
                        fs::write(&wpath, &wire_bytes)
                            .map_err(|e| format!("failed writing `{}`: {e}", wpath.display()))?;
                    }
                    let json_out = serde_json::to_string_pretty(&receipt).unwrap();
                    if let Some(out_path) = output {
                        fs::write(&out_path, format!("{json_out}\n"))
                            .map_err(|e| format!("failed writing `{}`: {e}", out_path.display()))?;
                    } else {
                        println!("{json_out}");
                    }
                    Ok(ExitCode::SUCCESS)
                }
                ReceiptCmd::Verify {
                    receipt,
                    source,
                    wire,
                    key_file,
                } => {
                    let key = resolve_external_key(key_file.as_deref(), &cwd)
                        .map_err(|e| e.to_string())?;
                    let rec_text = fs::read_to_string(&receipt)
                        .map_err(|e| format!("failed reading `{}`: {e}", receipt.display()))?;
                    let rec: Receipt = serde_json::from_str(&rec_text)
                        .map_err(|e| format!("invalid receipt JSON: {e}"))?;
                    let src = fs::read_to_string(&source)
                        .map_err(|e| format!("failed reading `{}`: {e}", source.display()))?;
                    let wire_bytes = match wire {
                        Some(ref w) => Some(
                            fs::read(w)
                                .map_err(|e| format!("failed reading `{}`: {e}", w.display()))?,
                        ),
                        None => None,
                    };
                    match verify_receipt(&rec, &src, wire_bytes.as_deref(), &key) {
                        Ok(()) => {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": true,
                                    "schema_id": rec.schema_id,
                                    "content_digest": rec.content_digest,
                                    "wire_sha256": rec.wire_sha256,
                                    "policy_digest": rec.policy_digest
                                }))
                                .unwrap()
                            );
                            Ok(ExitCode::SUCCESS)
                        }
                        Err(e) => {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": false,
                                    "error": e.to_string()
                                }))
                                .unwrap()
                            );
                            Ok(ExitCode::from(1))
                        }
                    }
                }
            }
        }
        Commands::Schema { target } => {
            let kind = match target {
                SchemaTarget::WakeGate => SchemaKind::WakeGateV1,
                SchemaTarget::Handoff => SchemaKind::HandoffV1,
                SchemaTarget::PeerHandoff => SchemaKind::PeerHandoffV1,
                SchemaTarget::ToolPolicy => SchemaKind::ToolPolicyV1,
            };
            print!("{}", schema_json_for(kind));
            Ok(ExitCode::SUCCESS)
        }
        Commands::Stats { input, prose } => {
            let text = read_text_input(&input)?;
            let doc = match compile_json(&text) {
                Ok(d) => d,
                Err(outcome) => {
                    eprintln!("{}", serde_json::to_string_pretty(&outcome).unwrap());
                    return Ok(ExitCode::from(1));
                }
            };
            let canon = serde_json::to_string(&to_canonical_json(&doc)).unwrap();
            let sig_text = serde_json::to_string(&encode_sig_text(&doc)).unwrap();
            let wire = encode_wire(&doc);
            let human = render_human_from_wire(&wire).map_err(|e| e.to_string())?;
            let enc_id = format!("0x{:016x}", encoding_id(doc.schema_id()));

            let raw_bytes = text.len();
            let canon_bytes = canon.len();
            let sig_text_bytes = sig_text.len();
            let wire_bytes = wire.len();
            let human_bytes = human.len();

            let mut report = json!({
                "schema_id": doc.schema_id(),
                "encoding_id": enc_id,
                "content_digest": content_digest(&doc),
                "bytes": {
                    "raw_json": raw_bytes,
                    "canonical_json": canon_bytes,
                    "sig_v7_text": sig_text_bytes,
                    "sdsl_binary_wire": wire_bytes,
                    "human_markdown": human_bytes
                },
                "ratios_vs_raw_json": {
                    "sdsl_wire_x": ((raw_bytes as f64 / wire_bytes as f64) * 100.0).round() / 100.0,
                    "sig_v7_text_x": ((raw_bytes as f64 / sig_text_bytes as f64) * 100.0).round() / 100.0
                },
                "ratios_vs_canonical_json": {
                    "sdsl_wire_x": ((canon_bytes as f64 / wire_bytes as f64) * 100.0).round() / 100.0,
                    "sig_v7_text_x": ((canon_bytes as f64 / sig_text_bytes as f64) * 100.0).round() / 100.0
                }
            });

            if let Some(prose_path) = prose {
                let prose_text = fs::read_to_string(&prose_path)
                    .map_err(|e| format!("failed reading `{}`: {e}", prose_path.display()))?;
                let prose_bytes = prose_text.len();
                report["bytes"]["prose"] = json!(prose_bytes);
                report["ratios_vs_prose"] = json!({
                    "sdsl_wire_x": ((prose_bytes as f64 / wire_bytes as f64) * 100.0).round() / 100.0,
                    "sig_v7_text_x": ((prose_bytes as f64 / sig_text_bytes as f64) * 100.0).round() / 100.0,
                    "human_markdown_x": ((prose_bytes as f64 / human_bytes as f64) * 100.0).round() / 100.0
                });
            }

            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            Ok(ExitCode::SUCCESS)
        }
        Commands::Mcp => {
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            mcp::run_mcp_stdio(&cwd)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}
