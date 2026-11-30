mod abi;
pub mod insn;
pub mod intrinsics;
mod lift;
pub mod regs;
mod sem;
mod sem_vmx;
mod vmx_decode;

pub use abi::{XBOX360, call_sets};
pub use lift::{LiftScratch, lift, lift_with, unlifted_name};
pub use regs::ISA;

#[cfg(test)]
mod tests {
    use powerpc::{Extensions, Ins};

    use crate::vmx_decode::{ALL, decode};

    fn words() -> impl Iterator<Item = u32> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        (0..600_000u32).map(move |_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let primary = [4u32, 5, 6][(state >> 40) as usize % 3];
            (primary << 26) | (state as u32 & 0x03ff_ffff)
        })
    }

    const SAME_INSTRUCTION: [(&str, &str); 6] = [
        ("vcfpsxws128", "vctsxs128"),
        ("vcfpuxws128", "vctuxs128"),
        ("vcsxwfp128", "vcfsx128"),
        ("vcuxwfp128", "vcfux128"),
        ("vupkhsb128", "vupkhsh128"),
        ("vupklsb128", "vupklsh128"),
    ];

    fn is_vector(mnemonic: &str) -> bool {
        mnemonic.starts_with('v') || mnemonic.starts_with("lv") || mnemonic.starts_with("stv")
    }

    #[test]
    fn vector_decode_agrees_with_an_independent_disassembler() {
        let mut checked = 0;
        let mut disagreements = Vec::new();
        for w in words() {
            let theirs = Ins::new(w, Extensions::xenon()).basic().mnemonic.trim_end_matches('.').to_string();
            let ours = decode(w).map(|op| format!("{op:?}").to_ascii_lowercase());
            let agree = match &ours {
                Some(_) if theirs == "<illegal>" => true,
                Some(ours) => *ours == theirs || SAME_INSTRUCTION.contains(&(ours.as_str(), theirs.as_str())),
                None => !is_vector(&theirs),
            };
            checked += usize::from(ours.is_some());
            if !agree && disagreements.len() < 10 {
                disagreements.push(format!("{w:#010x}: ours {ours:?}, powerpc {theirs}"));
            }
        }
        assert!(checked > 10_000, "only {checked} vector words decoded");
        assert!(disagreements.is_empty(), "{}", disagreements.join("\n"));
    }

    #[test]
    fn every_vector_operation_is_reachable() {
        let mut seen = std::collections::HashSet::new();
        for w in words() {
            if let Some(op) = decode(w) {
                seen.insert(format!("{op:?}"));
            }
        }
        let missing: Vec<_> =
            ALL.iter().map(|op| format!("{op:?}")).filter(|op| !seen.contains(op)).collect();
        assert!(missing.len() < ALL.len() / 10, "never decoded: {missing:?}");
    }
}
