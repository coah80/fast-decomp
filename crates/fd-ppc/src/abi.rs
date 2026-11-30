use fd_ir::{AbiDesc, RegId, RegSet};

use crate::regs::*;

const fn range(first: RegId, count: u16) -> RegSet {
    let mut set = RegSet::EMPTY;
    let mut i = 0;
    while i < count {
        set = set.union(RegSet::from_regs(&[RegId(first.0 + i)]));
        i += 1;
    }
    set
}

const fn cr_field(n: u16) -> RegSet {
    range(RegId(CR0LT.0 + n * 4), 4)
}

const INT_ARGS: [RegId; 8] = [R3, R4, R5, R6, R7, R8, R9, R10];
const VEC_ARGS: [RegId; 8] = [F1, F2, F3, F4, F5, F6, F7, F8];

const CALLEE_SAVED: RegSet = RegSet::from_regs(&[R2, R13])
    .union(range(R14, 18))
    .union(range(F14, 18))
    .union(range(V14, 18))
    .union(range(V64, 64))
    .union(cr_field(2))
    .union(cr_field(3))
    .union(cr_field(4));

const CALL_CLOBBERS: RegSet = RegSet::from_regs(&[R0, CA, OV, SO, LR, CTR])
    .union(range(R3, 10))
    .union(range(F0, 14))
    .union(range(V0, 14))
    .union(range(V32, 32))
    .union(cr_field(0))
    .union(cr_field(1))
    .union(cr_field(5))
    .union(cr_field(6))
    .union(cr_field(7));

pub static XBOX360: AbiDesc = AbiDesc {
    name: "xbox360",
    int_args: &INT_ARGS,
    vec_args: &VEC_ARGS,
    args_share_positions: false,
    floats_take_int_positions: true,
    int_results: &[R3],
    vec_results: &[F1, V2],
    callee_saved: CALLEE_SAVED,
    sp: R1,
    shadow_space: 0x50,
    red_zone: 0x400,
    call_clobbers: CALL_CLOBBERS,
    stack_align: 16,
    return_address_bytes: 0,
    link: Some(LR),
    entry_values: &[],
};

pub const fn call_sets(abi: &AbiDesc) -> (RegSet, RegSet) {
    abi.call_site_sets()
}
