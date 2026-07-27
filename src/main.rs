use std::process::ExitCode;
use txlint::{from_hex, lint, Severity, Tx};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        eprintln!("txlint <calldata-hex> [--value <hex>] [--to-eoa] [--now <unix>]");
        eprintln!();
        eprintln!("  txlint 0x095ea7b3...ffff");
        eprintln!("  txlint 0xa9059cbb... --value 0x64");
        return ExitCode::from(2);
    }

    let data = match from_hex(&args[0]) {
        Some(d) => d,
        None => {
            eprintln!("bad hex");
            return ExitCode::from(2);
        }
    };

    let mut tx = Tx { data, ..Default::default() };
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--value" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| from_hex(s)) {
                    let mut w = [0u8; 32];
                    let start = 32usize.saturating_sub(v.len());
                    w[start..].copy_from_slice(&v[v.len().saturating_sub(32)..]);
                    tx.value = Some(w);
                }
            }
            "--to-eoa" => tx.to_is_contract = Some(false),
            "--now" => {
                i += 1;
                tx.now = args.get(i).and_then(|s| s.parse().ok());
            }
            _ => {}
        }
        i += 1;
    }

    let findings = lint(&tx);
    if findings.is_empty() {
        println!("clean");
        return ExitCode::SUCCESS;
    }

    let mut worst = Severity::Info;
    for f in &findings {
        println!("{:<7} {:<28} {}", f.severity.label(), f.rule, f.message);
        if f.severity > worst {
            worst = f.severity;
        }
    }

    match worst {
        Severity::Danger => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}
