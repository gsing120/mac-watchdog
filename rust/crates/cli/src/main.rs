#![forbid(unsafe_code)]
//! Zero-dependency CLI wrapper around the formally verified `mac-watchdog-kernel`.
//!
//! Subcommands:
//! - `score --signals <u32|0xHEX>`: evaluate an 8-bit signal bitmask.
//! - `risk-score <u:0|1> <k:0|1> <p:0|1> <n:0|1>`: evaluate the 4-flag core kernel.
//! - `verdict --high <u32> --drift <u32> --incomplete <u32>`: compute the verified exit code & JSON verdict.
//! - `correlate --launch <u32> --process <u32> --tcc <u32>`: combine and score correlated entity signals.
//! - `golden-table`: print the canonical JSON golden vector table (16 core rows + 256 signal rows + exit-code vectors) for cross-language parity tests.
//! - `self-check`: run exhaustive runtime checks over the entire 16-row and 256-row kernel domains.

use std::env;
use std::process::ExitCode;

use mac_watchdog_kernel::{
    audit_exit_code, correlate_entity_signals, risk_score, saturating_add_cap, severity,
    signal_risk_score, EXIT_BASELINE_DRIFT, EXIT_CLEAN, EXIT_HIGH_FINDING, EXIT_INCOMPLETE,
    EXIT_USAGE_OR_INPUT_ERROR, SIG_BAD_SIGNATURE, SIG_DYLD_INSERT, SIG_INLINE_DANGER,
    SIG_NAME_SUSPICIOUS, SIG_NETWORK, SIG_PERSISTENCE, SIG_PRIVACY_GRANT, SIG_UNUSUAL_PATH,
    STRONG_SIGNAL_MASK,
};

fn severity_name(sev: u32) -> &'static str {
    match sev {
        2 => "high",
        1 => "medium",
        _ => "low",
    }
}

fn verdict_name(code: u32) -> &'static str {
    match code {
        EXIT_CLEAN => "clean",
        EXIT_HIGH_FINDING => "high_finding",
        EXIT_INCOMPLETE => "incomplete",
        EXIT_BASELINE_DRIFT => "baseline_drift",
        _ => "error",
    }
}

fn parse_u32(raw: &str) -> Result<u32, String> {
    if raw.is_empty() {
        return Err("empty integer value".into());
    }
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid hex u32: {raw}"));
        }
        u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hex u32: {raw}"))
    } else {
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid decimal u32: {raw}"));
        }
        raw.parse::<u32>()
            .map_err(|_| format!("invalid decimal u32: {raw}"))
    }
}

fn parse_bool_flag(raw: &str) -> Result<bool, String> {
    match raw {
        "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        _ => Err(format!("expected 0|1|false|true, got: {raw}")),
    }
}

/// Strictly parses a fixed set of named `--flag <u32>` or `--flag=<u32>` options.
///
/// Rejects unknown flags, unexpected positional arguments, missing values, and
/// duplicate flags so malformed invocations never silently fall back to defaults.
fn parse_strict_u32_flags<const N: usize>(
    args: &[String],
    spec: [(&str, Option<u32>); N],
) -> Result<[u32; N], String> {
    let mut values: [Option<u32>; N] = [None; N];
    let mut i = 0;
    while i < args.len() {
        let token = &args[i];
        let (flag, inline_val) = match token.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v)),
            _ => (token.as_str(), None),
        };
        let Some(idx) = spec.iter().position(|(name, _)| *name == flag) else {
            return Err(format!("unexpected argument or unknown flag: {token}"));
        };
        if values[idx].is_some() {
            return Err(format!("duplicate flag: {flag}"));
        }
        let raw_val = match inline_val {
            Some(v) => v,
            None => {
                i += 1;
                args.get(i)
                    .map(String::as_str)
                    .ok_or_else(|| format!("missing value for {flag}"))?
            }
        };
        values[idx] = Some(parse_u32(raw_val)?);
        i += 1;
    }

    let mut out = [0u32; N];
    for idx in 0..N {
        out[idx] = match (values[idx], spec[idx].1) {
            (Some(v), _) => v,
            (None, Some(default)) => default,
            (None, None) => return Err(format!("missing required flag {}", spec[idx].0)),
        };
    }
    Ok(out)
}

fn cmd_score(args: &[String]) -> Result<(), String> {
    let [signals] = parse_strict_u32_flags(args, [("--signals", None)])?;
    let score = signal_risk_score(signals);
    let sev = severity(score);
    println!(
        "{{\"signals\":{},\"masked_signals\":{},\"score\":{},\"severity_code\":{},\"severity\":\"{}\"}}",
        signals,
        signals & 0xFF,
        score,
        sev,
        severity_name(sev)
    );
    Ok(())
}

fn cmd_risk_score(args: &[String]) -> Result<(), String> {
    if args.len() != 4 {
        return Err("usage: mac-watchdog-check risk-score <u:0|1> <k:0|1> <p:0|1> <n:0|1>".into());
    }
    let u = parse_bool_flag(&args[0])?;
    let k = parse_bool_flag(&args[1])?;
    let p = parse_bool_flag(&args[2])?;
    let n = parse_bool_flag(&args[3])?;
    let score = risk_score(u, k, p, n);
    let sev = severity(score);
    println!(
        "{{\"unusual_path\":{},\"keep_alive\":{},\"privacy_grant\":{},\"network\":{},\"score\":{},\"severity_code\":{},\"severity\":\"{}\"}}",
        u,
        k,
        p,
        n,
        score,
        sev,
        severity_name(sev)
    );
    Ok(())
}

fn cmd_verdict(args: &[String]) -> Result<u32, String> {
    let [high, drift, incomplete] = parse_strict_u32_flags(
        args,
        [
            ("--high", Some(0)),
            ("--drift", Some(0)),
            ("--incomplete", Some(0)),
        ],
    )?;
    let code = audit_exit_code(high, drift, incomplete);
    println!(
        "{{\"high\":{},\"drift\":{},\"incomplete\":{},\"exit_code\":{},\"verdict\":\"{}\"}}",
        high,
        drift,
        incomplete,
        code,
        verdict_name(code)
    );
    Ok(code)
}

fn cmd_correlate(args: &[String]) -> Result<(), String> {
    let [launch, process, tcc] = parse_strict_u32_flags(
        args,
        [
            ("--launch", Some(0)),
            ("--process", Some(0)),
            ("--tcc", Some(0)),
        ],
    )?;
    let combined = correlate_entity_signals(launch, process, tcc);
    let score = signal_risk_score(combined);
    let sev = severity(score);
    println!(
        "{{\"launch\":{},\"process\":{},\"tcc\":{},\"combined\":{},\"score\":{},\"severity_code\":{},\"severity\":\"{}\"}}",
        launch,
        process,
        tcc,
        combined,
        score,
        sev,
        severity_name(sev)
    );
    Ok(())
}

fn cmd_golden_table(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err("golden-table accepts no arguments".into());
    }
    let mut out = String::with_capacity(16384);
    out.push_str(
        "{\n  \"schema_version\": 1,\n  \"kernel_version\": \"0.2.0\",\n  \"risk_score_16\": [\n",
    );
    for m in 0u32..16 {
        let u = (m & 1) != 0;
        let k = (m & 2) != 0;
        let p = (m & 4) != 0;
        let n = (m & 8) != 0;
        let s = risk_score(u, k, p, n);
        let sev = severity(s);
        let comma = if m + 1 < 16 { "," } else { "" };
        out.push_str(&format!(
            "    {{\"u\":{},\"k\":{},\"p\":{},\"n\":{},\"score\":{},\"severity\":{}}}{}\n",
            u, k, p, n, s, sev, comma
        ));
    }
    out.push_str("  ],\n  \"signal_risk_256\": [\n");
    for sig in 0u32..256 {
        let s = signal_risk_score(sig);
        let sev = severity(s);
        let comma = if sig + 1 < 256 { "," } else { "" };
        out.push_str(&format!(
            "    {{\"signals\":{},\"score\":{},\"severity\":{}}}{}\n",
            sig, s, sev, comma
        ));
    }
    out.push_str("  ],\n  \"verdict_cases\": [\n");
    let vcases = [
        (0u32, 0u32, 0u32),
        (1, 0, 0),
        (0, 1, 0),
        (0, 0, 1),
        (1, 1, 1),
        (0, 2, 1),
        (3, 0, 2),
        (0, 0, u32::MAX),
    ];
    for (idx, &(h, d, inc)) in vcases.iter().enumerate() {
        let code = audit_exit_code(h, d, inc);
        let comma = if idx + 1 < vcases.len() { "," } else { "" };
        out.push_str(&format!(
            "    {{\"high\":{},\"drift\":{},\"incomplete\":{},\"exit_code\":{},\"verdict\":\"{}\"}}{}\n",
            h,
            d,
            inc,
            code,
            verdict_name(code),
            comma
        ));
    }
    out.push_str("  ]\n}\n");
    print!("{out}");
    Ok(())
}

fn cmd_self_check(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err("self-check accepts no arguments".into());
    }
    for m in 0u32..16 {
        let u = (m & 1) != 0;
        let k = (m & 2) != 0;
        let p = (m & 4) != 0;
        let n = (m & 8) != 0;
        let s = risk_score(u, k, p, n);
        if !u && severity(s) >= 2 {
            return Err(format!("benign non-high violation at mask {m}"));
        }
    }
    for sig in 0u32..256 {
        let s = signal_risk_score(sig);
        if s > 100 {
            return Err(format!("score bound violation at signals {sig}: {s}"));
        }
        if sig.count_ones() <= 1 && severity(s) >= 2 {
            return Err(format!("single-signal high violation at signals {sig}"));
        }
        if (sig & STRONG_SIGNAL_MASK) == 0 && severity(s) >= 2 {
            return Err(format!("weak-signals high violation at signals {sig}"));
        }
        for bit in 0..8 {
            if signal_risk_score(sig | (1 << bit)) < s {
                return Err(format!(
                    "monotonicity violation at signals {sig}, bit {bit}"
                ));
            }
        }
    }
    if saturating_add_cap(u32::MAX, u32::MAX, 100) != 100 {
        return Err("saturating_add_cap overflow check failed".into());
    }
    if audit_exit_code(0, 0, 1) == EXIT_CLEAN {
        return Err("no-false-clean check failed".into());
    }
    let combo = correlate_entity_signals(
        SIG_UNUSUAL_PATH | SIG_PERSISTENCE,
        SIG_NETWORK,
        SIG_PRIVACY_GRANT,
    );
    if severity(signal_risk_score(combo)) != 2 {
        return Err("correlated high check failed".into());
    }
    let benign = correlate_entity_signals(
        SIG_PERSISTENCE | SIG_NAME_SUSPICIOUS,
        SIG_NETWORK,
        SIG_PRIVACY_GRANT,
    );
    if severity(signal_risk_score(benign)) >= 2 {
        return Err("correlated benign check failed".into());
    }
    // Reference all signal constants so no drift goes undetected.
    let all = SIG_UNUSUAL_PATH
        | SIG_BAD_SIGNATURE
        | SIG_INLINE_DANGER
        | SIG_DYLD_INSERT
        | SIG_PERSISTENCE
        | SIG_PRIVACY_GRANT
        | SIG_NETWORK
        | SIG_NAME_SUSPICIOUS;
    if all != 0xFF {
        return Err("signal bitmask coverage mismatch".into());
    }
    println!("{{\"status\":\"ok\",\"checked_core_states\":16,\"checked_signal_states\":256}}");
    Ok(())
}

fn usage() -> &'static str {
    "Usage: mac-watchdog-check <score|risk-score|verdict|correlate|golden-table|self-check> [args]"
}

fn run(args: &[String]) -> Result<u32, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(usage().into());
    };
    let rest = &args[1..];
    match cmd {
        "score" => {
            cmd_score(rest)?;
            Ok(0)
        }
        "risk-score" => {
            cmd_risk_score(rest)?;
            Ok(0)
        }
        "verdict" => cmd_verdict(rest),
        "correlate" => {
            cmd_correlate(rest)?;
            Ok(0)
        }
        "golden-table" => {
            cmd_golden_table(rest)?;
            Ok(0)
        }
        "self-check" => {
            cmd_self_check(rest)?;
            Ok(0)
        }
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(0)
        }
        other => Err(format!("unknown subcommand `{other}`\n{}", usage())),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code as u8),
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(EXIT_USAGE_OR_INPUT_ERROR as u8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn cli_self_check_passes() {
        assert!(cmd_self_check(&[]).is_ok());
        assert!(cmd_self_check(&svec(&["extra"])).is_err());
    }

    #[test]
    fn cli_verdict_codes_and_strict_flags() {
        assert_eq!(
            run(&svec(&[
                "verdict",
                "--high",
                "0",
                "--drift",
                "0",
                "--incomplete",
                "0"
            ])),
            Ok(EXIT_CLEAN)
        );
        assert_eq!(
            run(&svec(&["verdict", "--high=5"])),
            Ok(EXIT_HIGH_FINDING)
        );
        assert_eq!(
            run(&svec(&["verdict", "--incomplete=1", "--drift=3"])),
            Ok(EXIT_INCOMPLETE)
        );
        assert_eq!(
            run(&svec(&["verdict", "--high", "1", "--incomplete", "1"])),
            Ok(EXIT_HIGH_FINDING)
        );
        assert_eq!(
            run(&svec(&["verdict", "--drift", "2"])),
            Ok(EXIT_BASELINE_DRIFT)
        );
        // Strict rejection of unknown flags, duplicates, positionals, missing values
        assert!(run(&svec(&["verdict", "--high", "0", "--high", "5"])).is_err());
        assert!(run(&svec(&["verdict", "--bogus", "1"])).is_err());
        assert!(run(&svec(&["verdict", "positional"])).is_err());
        assert!(run(&svec(&["verdict", "--high"])).is_err());
    }

    #[test]
    fn cli_parses_strict_u32_and_bools() {
        assert_eq!(parse_u32("0x11"), Ok(0x11));
        assert_eq!(parse_u32("0xFFFFFFFF"), Ok(u32::MAX));
        assert_eq!(parse_u32("17"), Ok(17));
        assert!(parse_u32("").is_err());
        assert!(parse_u32("+5").is_err());
        assert!(parse_u32("0x+5").is_err());
        assert!(parse_u32("0x100000000").is_err());
        assert!(parse_u32("nope").is_err());

        assert_eq!(parse_bool_flag("0"), Ok(false));
        assert_eq!(parse_bool_flag("1"), Ok(true));
        assert_eq!(parse_bool_flag("false"), Ok(false));
        assert_eq!(parse_bool_flag("true"), Ok(true));
        assert!(parse_bool_flag("yes").is_err());
    }

    #[test]
    fn cli_score_risk_score_and_correlate_validation() {
        assert_eq!(run(&svec(&["score", "--signals=0x11"])), Ok(0));
        assert!(run(&svec(&["score"])).is_err());
        assert!(run(&svec(&["score", "--signals", "1", "--extra", "2"])).is_err());

        assert_eq!(run(&svec(&["risk-score", "0", "1", "1", "1"])), Ok(0));
        assert!(run(&svec(&["risk-score", "0", "1", "1"])).is_err());
        assert!(run(&svec(&["risk-score", "0", "1", "1", "maybe"])).is_err());

        assert_eq!(
            run(&svec(&[
                "correlate",
                "--launch=0x11",
                "--process=0x40",
                "--tcc=0x20"
            ])),
            Ok(0)
        );
        assert!(run(&svec(&["correlate", "--launch=1", "--launch=2"])).is_err());
        assert!(run(&svec(&["golden-table", "--bad"])).is_err());
        assert!(run(&[]).is_err());
    }
}
