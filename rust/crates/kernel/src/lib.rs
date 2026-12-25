#![forbid(unsafe_code)]
//! Pointer-free scalar risk, two-signal policy, and coverage-honesty kernel
//! for `mac-watchdog` (Anneal MIR Profile v1).
//!
//! Every exported function in this crate is total, panic-free, overflow-safe,
//! and dependency-free so it can be formally verified in Lean 4 via
//! `cargo anneal verify` and mirrored bit-for-bit by the Python auditor.

/// Bit 0: Binary or script executes from a high-risk user-writable/temp root
/// (`/tmp`, `/var/tmp`, `/var/folders`, `/users/shared`, `/.cache/`, `/downloads/`).
pub const SIG_UNUSUAL_PATH: u32 = 1 << 0;
/// Bit 1: Invalid, missing, ad-hoc, or unverified code signature (including
/// unverified `com.apple.*` claims).
pub const SIG_BAD_SIGNATURE: u32 = 1 << 1;
/// Bit 2: Dangerous inline payload (`curl|sh`, `base64 -d`, `/dev/tcp/`,
/// reverse-shell shape: interactive shell holding an established TCP socket).
pub const SIG_INLINE_DANGER: u32 = 1 << 2;
/// Bit 3: Dynamic linker injection (`DYLD_INSERT_LIBRARIES` / `DYLD_LIBRARY_PATH`).
pub const SIG_DYLD_INSERT: u32 = 1 << 3;
/// Bit 4: Persistence mechanism (`LaunchAgent`, `LaunchDaemon`, `KeepAlive`,
/// `RunAtLoad`, or cron job).
pub const SIG_PERSISTENCE: u32 = 1 << 4;
/// Bit 5: Sensitive TCC privacy grant (Full Disk Access, Screen Recording,
/// Input Monitoring, Accessibility, Automation, Endpoint Security).
pub const SIG_PRIVACY_GRANT: u32 = 1 << 5;
/// Bit 6: Active network socket (established or listening TCP/UDP).
pub const SIG_NETWORK: u32 = 1 << 6;
/// Bit 7: Suspicious or masquerading process/label name alone.
pub const SIG_NAME_SUSPICIOUS: u32 = 1 << 7;

/// Bitmask covering all four strong forensic signals (bits 0..=3).
pub const STRONG_SIGNAL_MASK: u32 =
    SIG_UNUSUAL_PATH | SIG_BAD_SIGNATURE | SIG_INLINE_DANGER | SIG_DYLD_INSERT;

/// Bitmask covering all eight defined signal bits (bits 0..=7).
pub const ALL_SIGNAL_MASK: u32 = 0xFF;

/// Score threshold for Medium severity (`1`).
pub const SEVERITY_MEDIUM_THRESHOLD: u32 = 25;
/// Score threshold for High severity (`2`).
pub const SEVERITY_HIGH_THRESHOLD: u32 = 50;
/// Maximum risk score cap.
pub const MAX_RISK_SCORE: u32 = 100;

/// Exit code for a clean, complete audit with zero high findings and zero drift.
pub const EXIT_CLEAN: u32 = 0;
/// Exit code when at least one High severity finding was detected.
pub const EXIT_HIGH_FINDING: u32 = 1;
/// Exit code reserved for CLI usage / invalid baseline errors (never emitted by
/// [`audit_exit_code`], keeping it disjoint from `argparse`'s exit code 2).
pub const EXIT_USAGE_OR_INPUT_ERROR: u32 = 2;
/// Exit code when no High finding occurred, but at least one collector was
/// incomplete, unreadable, skipped, or failed (No-False-Clean invariant).
pub const EXIT_INCOMPLETE: u32 = 3;
/// Exit code when the audit completed with no High findings, but baseline drift
/// was detected.
pub const EXIT_BASELINE_DRIFT: u32 = 4;

/// Core 4-flag scalar risk score with benign-app non-high weighting.
///
/// Weights:
/// - `unusual_path`: +50
/// - `privacy_grant`: +25
/// - `network`: +15
/// - `keep_alive`: +5
///
/// Design invariants:
/// - Maximum score is `95 <= 100`.
/// - Without `unusual_path`, the maximum combination (`keep_alive + privacy_grant + network`)
///   scores `45 < 50` (Medium), preventing false High alerts on legitimate apps
///   such as video conferencing, VPNs, or backup agents.
/// - Strictly monotone in every boolean flag.
pub fn risk_score(unusual_path: bool, keep_alive: bool, privacy_grant: bool, network: bool) -> u32 {
    (unusual_path as u32) * 50
        + (keep_alive as u32) * 5
        + (privacy_grant as u32) * 25
        + (network as u32) * 15
}

/// Evaluates an 8-bit forensic signal bitmask under the Two-Signal High Policy.
///
/// High bits (`signals & !0xFF`) are ignored so any `u32` input is total and
/// normalized.
///
/// Weights:
/// - Strong signals (bits 0..=3): +40 each (`unusual_path`, `bad_signature`,
///   `inline_danger`, `dyld_insert`).
/// - Operational/context signals: `persistence` (+10), `privacy_grant` (+15),
///   `network` (+15), `name_suspicious` (+5).
/// - Saturated at `100`.
///
/// Formal policy guarantees:
/// 1. **Single-Signal Non-High**: No single signal bit alone reaches 50 (max is 40).
/// 2. **No-Strong-Signal Non-High**: If `(signals & STRONG_SIGNAL_MASK) == 0`,
///    the maximum score across all operational/name signals is `10 + 15 + 15 + 5 = 45 < 50`.
/// 3. **Two-Signal High**: Any strong signal paired with `persistence` (+10),
///    `privacy_grant` (+15), `network` (+15), or a second strong signal (+40)
///    reaches `>= 50` (High).
/// 4. **Bitwise Monotonicity**: Setting additional bits never lowers the score.
/// 5. **Active Saturation**: Multi-signal compromises saturate cleanly at `100`.
pub fn signal_risk_score(signals: u32) -> u32 {
    let m = signals & ALL_SIGNAL_MASK;
    let op = ((m >> 4) & 1) * 10
        + (((m >> 5) & 1) + ((m >> 6) & 1)) * 15
        + ((m >> 7) & 1) * 5;
    if (m & STRONG_SIGNAL_MASK) == 0 {
        op
    } else {
        let strong = ((m & 1) + ((m >> 1) & 1) + ((m >> 2) & 1) + ((m >> 3) & 1)) * 40;
        let s = strong + op;
        if s > MAX_RISK_SCORE {
            MAX_RISK_SCORE
        } else {
            s
        }
    }
}

/// Maps a numeric risk score to a discrete severity tier:
/// - `0`: Low / Informational (`score < 25`)
/// - `1`: Medium (`25 <= score < 50`)
/// - `2`: High (`score >= 50`)
pub fn severity(score: u32) -> u32 {
    if score >= SEVERITY_HIGH_THRESHOLD {
        2
    } else if score >= SEVERITY_MEDIUM_THRESHOLD {
        1
    } else {
        0
    }
}

/// Computes `min(a + b, cap)` without integer overflow across the entire
/// `u32 × u32 × u32` domain.
pub fn saturating_add_cap(a: u32, b: u32, cap: u32) -> u32 {
    let s = a.saturating_add(b);
    if s > cap {
        cap
    } else {
        s
    }
}

/// Determines the deterministic CLI exit code from audit counts while enforcing
/// the No-False-Clean and Usage-Code-Disjointness invariants.
///
/// Priority order:
/// 1. `high_count > 0` => `1` ([`EXIT_HIGH_FINDING`])
/// 2. `incomplete_count > 0` => `3` ([`EXIT_INCOMPLETE`])
/// 3. `drift_count > 0` => `4` ([`EXIT_BASELINE_DRIFT`])
/// 4. otherwise => `0` ([`EXIT_CLEAN`])
///
/// Never returns `2` (reserved for CLI usage / invalid baseline errors).
pub fn audit_exit_code(high_count: u32, drift_count: u32, incomplete_count: u32) -> u32 {
    if high_count > 0 {
        EXIT_HIGH_FINDING
    } else if incomplete_count > 0 {
        EXIT_INCOMPLETE
    } else if drift_count > 0 {
        EXIT_BASELINE_DRIFT
    } else {
        EXIT_CLEAN
    }
}

/// Combines signal bitmasks from launchd persistence, live network process, and
/// TCC privacy grant evidence for a single correlated entity.
///
/// Masked to [`ALL_SIGNAL_MASK`] (`0xFF`) so unknown high bits are rejected.
pub fn correlate_entity_signals(
    launch_signals: u32,
    process_signals: u32,
    tcc_signals: u32,
) -> u32 {
    (launch_signals | process_signals | tcc_signals) & ALL_SIGNAL_MASK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_score_exhaustive_16() {
        for m in 0u32..16 {
            let u = (m & 1) != 0;
            let k = (m & 2) != 0;
            let p = (m & 4) != 0;
            let n = (m & 8) != 0;
            let s = risk_score(u, k, p, n);
            let expected = 50 * u32::from(u)
                + 5 * u32::from(k)
                + 25 * u32::from(p)
                + 15 * u32::from(n);
            assert_eq!(s, expected);
            assert!(s <= 95);
            // Benign-app non-high invariant: without unusual_path, severity < 2.
            if !u {
                assert!(s <= 45);
                assert!(severity(s) < 2);
            } else {
                assert_eq!(severity(s), 2);
            }
            // Monotonicity in every single flag.
            for bit in 0..4 {
                let m2 = m | (1 << bit);
                let s2 = risk_score(
                    (m2 & 1) != 0,
                    (m2 & 2) != 0,
                    (m2 & 4) != 0,
                    (m2 & 8) != 0,
                );
                assert!(s2 >= s);
                assert!(severity(s2) >= severity(s));
            }
        }
    }

    #[test]
    fn signal_risk_score_exhaustive_256() {
        let mut saw_saturated = false;
        for s in 0u32..256 {
            let score = signal_risk_score(s);
            let raw = 40 * u32::from((s & SIG_UNUSUAL_PATH) != 0)
                + 40 * u32::from((s & SIG_BAD_SIGNATURE) != 0)
                + 40 * u32::from((s & SIG_INLINE_DANGER) != 0)
                + 40 * u32::from((s & SIG_DYLD_INSERT) != 0)
                + 10 * u32::from((s & SIG_PERSISTENCE) != 0)
                + 15 * u32::from((s & SIG_PRIVACY_GRANT) != 0)
                + 15 * u32::from((s & SIG_NETWORK) != 0)
                + 5 * u32::from((s & SIG_NAME_SUSPICIOUS) != 0);
            assert_eq!(score, raw.min(100));
            assert!(score <= 100);
            if raw > 100 {
                assert_eq!(score, 100);
                saw_saturated = true;
            }

            // High bits outside 0xFF are ignored.
            assert_eq!(signal_risk_score(s | 0xDEAD_BE00), score);

            // Invariant 1: No single signal alone is ever HIGH.
            if s.count_ones() <= 1 {
                assert!(score <= 40);
                assert!(severity(score) < 2);
            }

            // Invariant 2: No strong signal => NEVER HIGH (max 45).
            if (s & STRONG_SIGNAL_MASK) == 0 {
                assert!(score <= 45);
                assert!(severity(score) < 2);
            }

            // Invariant 3: Any strong signal + any operational signal (or 2nd strong) => HIGH.
            let strong_count = (s & STRONG_SIGNAL_MASK).count_ones();
            let op_present = (s & (SIG_PERSISTENCE | SIG_PRIVACY_GRANT | SIG_NETWORK)) != 0;
            if strong_count >= 2 || (strong_count >= 1 && op_present) {
                assert!(score >= 50);
                assert_eq!(severity(score), 2);
            }

            // Invariant 4: Bitwise monotonicity.
            for bit in 0..8 {
                let s2 = s | (1 << bit);
                assert!(signal_risk_score(s2) >= score);
                assert!(severity(signal_risk_score(s2)) >= severity(score));
            }
        }
        assert!(saw_saturated, "saturation branch must be reachable");
    }

    #[test]
    fn severity_boundaries_and_monotonicity() {
        let cases = [
            (0, 0),
            (1, 0),
            (24, 0),
            (25, 1),
            (45, 1),
            (49, 1),
            (50, 2),
            (95, 2),
            (100, 2),
            (u32::MAX, 2),
        ];
        for (score, want) in cases {
            assert_eq!(severity(score), want);
        }
        for i in 0..cases.len() {
            for j in i..cases.len() {
                assert!(severity(cases[i].0) <= severity(cases[j].0));
            }
        }
    }

    #[test]
    fn saturating_add_cap_properties() {
        let vals = [0u32, 1, 24, 25, 49, 50, 90, 100, u32::MAX - 1, u32::MAX];
        for &a in &vals {
            for &b in &vals {
                for &cap in &vals {
                    let r = saturating_add_cap(a, b, cap);
                    let expected = (u64::from(a) + u64::from(b)).min(u64::from(cap)) as u32;
                    assert_eq!(r, expected);
                    assert_eq!(r, saturating_add_cap(b, a, cap));
                    assert!(r <= cap);
                }
            }
        }
    }

    #[test]
    fn audit_exit_code_invariants() {
        let vals = [0u32, 1, 2, 5, u32::MAX];
        for &h in &vals {
            for &d in &vals {
                for &inc in &vals {
                    let code = audit_exit_code(h, d, inc);
                    assert_ne!(code, EXIT_USAGE_OR_INPUT_ERROR);
                    assert!(matches!(
                        code,
                        EXIT_CLEAN | EXIT_HIGH_FINDING | EXIT_INCOMPLETE | EXIT_BASELINE_DRIFT
                    ));
                    assert_eq!(code == EXIT_CLEAN, h == 0 && d == 0 && inc == 0);
                    if inc > 0 {
                        assert_ne!(code, EXIT_CLEAN);
                    }
                    if h > 0 {
                        assert_eq!(code, EXIT_HIGH_FINDING);
                    }
                }
            }
        }
    }

    #[test]
    fn correlate_entity_signals_properties() {
        // Benign meeting app: LaunchAgent + TCC Screen Recording + Network = 40 (Medium)
        let benign = correlate_entity_signals(SIG_PERSISTENCE, SIG_NETWORK, SIG_PRIVACY_GRANT);
        assert_eq!(signal_risk_score(benign), 40);
        assert_eq!(severity(signal_risk_score(benign)), 1);

        // Malware: LaunchAgent in /tmp + TCC + Network = 80 (High)
        let evil = correlate_entity_signals(
            SIG_UNUSUAL_PATH | SIG_PERSISTENCE,
            SIG_NETWORK,
            SIG_PRIVACY_GRANT,
        );
        assert_eq!(signal_risk_score(evil), 80);
        assert_eq!(severity(signal_risk_score(evil)), 2);

        // Commutativity, idempotence, masking
        assert_eq!(
            correlate_entity_signals(0xDEAD_0001, 0xBEEF_0010, 0xCAFE_0040),
            SIG_UNUSUAL_PATH | SIG_PERSISTENCE | SIG_NETWORK
        );
    }
}
