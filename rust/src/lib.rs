//! Pointer-free scalar risk kernels (Anneal Alpha Profile v1 friendly).
pub fn risk_score(unusual_path: bool, keep_alive: bool, privacy_grant: bool, network: bool) -> u32 {
    let mut s = 0u32;
    if unusual_path { s += 50; }
    if keep_alive { s += 10; }
    if privacy_grant { s += 25; }
    if network { s += 15; }
    if s > 100 { 100 } else { s }
}
pub fn severity(score: u32) -> u32 { if score >= 50 { 2 } else if score >= 25 { 1 } else { 0 } }
pub fn saturating_add_cap(a: u32, b: u32, cap: u32) -> u32 {
    let s = a.saturating_add(b);
    if s > cap { cap } else { s }
}
#[cfg(test)] mod tests { use super::*;
 #[test] fn scores(){ assert_eq!(risk_score(true,false,false,true),65); assert_eq!(severity(65),2); assert_eq!(saturating_add_cap(90,90,100),100); }
}
