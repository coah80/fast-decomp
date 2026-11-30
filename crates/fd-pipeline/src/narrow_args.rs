use fd_analysis::interface::{Interface, Loc};
use fd_core::Va;
use fd_ir::{Function, Inst, InstData, Op, Sub, Ty, Value};

const MAX_DEPTH: u32 = 4;

pub(crate) fn narrow_call_args(func: &mut Function, interface: &mut Interface) -> u32 {
    let ptr_bits = func.isa().ptr_ty().bits();
    if ptr_bits >= 64 {
        return 0;
    }
    let mut changed = 0;
    for c in 0..interface.calls.len() {
        let call = interface.calls[c].call;
        if func.inst_block(call).is_none() || !matches!(func.op(call), Op::Call | Op::TailCall) {
            continue;
        }
        let (start, len) = interface.calls[c].args;
        for k in start as usize..(start + len) as usize {
            let arg = interface.args[k];
            let (Loc::Reg(reg), Some(value)) = (arg.loc, arg.value) else { continue };
            if u32::from(arg.bits) != ptr_bits || func.ty(value).bits() != 64 || !arithmetic(func, value) {
                continue;
            }
            let reads = func.site_reads(func.inst(call).site());
            let fixed = func.args(call).len() - reads.len();
            let Some(index) = reads.iter().position(|&r| r == reg).map(|i| fixed + i) else { continue };
            if func.args(call)[index] != value {
                continue;
            }
            let va = func.inst_va(call);
            let narrow = Ty::bits_of(ptr_bits);
            let low = low_bits(func, value, narrow, call, va, MAX_DEPTH);
            let wide = insert(func, InstData::unary(Op::ZExt, Sub::NONE, Ty::I64, low, 0), call, va);
            func.args_mut(call)[index] = wide;
            let (shown_start, shown_len) = interface.calls[c].shown;
            for range in [start..start + len, shown_start..shown_start + shown_len] {
                for other in &mut interface.args[range.start as usize..range.end as usize] {
                    if other.value == Some(value) && other.loc == arg.loc {
                        other.value = Some(wide);
                    }
                }
            }
            changed += 1;
        }
    }
    changed
}

fn arithmetic(func: &Function, value: Inst) -> bool {
    let data = func.inst(value);
    data.lane().is_scalar() && matches!(data.op, Op::Add | Op::Sub | Op::EntryReg | Op::Param)
}

fn insert(func: &mut Function, data: InstData, before: Inst, va: Va) -> Inst {
    let inst = func.create_inst(data, va);
    func.insert_before(inst, before);
    inst
}

fn low_bits(func: &mut Function, value: Inst, ty: Ty, before: Inst, va: Va, depth: u32) -> Inst {
    let data = *func.inst(value);
    if let Some(c) = func.const_u64(value) {
        let mask = (1u64 << ty.bits()) - 1;
        let k = func.const_data(&Value::new(ty, c & mask));
        return insert(func, k, before, va);
    }
    if !data.lane().is_scalar() {
        return insert(func, InstData::unary(Op::Trunc, Sub::NONE, ty, value, 0), before, va);
    }
    match data.op {
        Op::ZExt | Op::SExt if func.ty(func.args(value)[0]) == ty => func.args(value)[0],
        Op::Add | Op::Sub | Op::Mul | Op::And | Op::Or | Op::Xor if depth > 0 => {
            let (a, b) = (func.args(value)[0], func.args(value)[1]);
            let a = low_bits(func, a, ty, before, va, depth - 1);
            let b = low_bits(func, b, ty, before, va, depth - 1);
            insert(func, InstData::binary(data.op, Sub::NONE, ty, a, b, 0), before, va)
        }
        _ => insert(func, InstData::unary(Op::Trunc, Sub::NONE, ty, value, 0), before, va),
    }
}
