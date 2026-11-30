use fd_ir::{FToIMode, FloatCC, Inst, InstData, IntCC, Lane, MinMaxKind, Op, RoundMode, Sub, Ty, Value};

use crate::intrinsics;
use crate::lift::{Class, Lifter};
use crate::regs::{self, VSCR};
use crate::sem::Unsupported;
use crate::vmx_decode::{Form, Vop, decode};

type R = Result<(), Unsupported>;

#[derive(Clone, Copy, Default)]
struct Fields {
    vd: u32,
    va: u32,
    vb: u32,
    vc: u32,
    imm: u32,
    z: u32,
    rc: bool,
    ra: u32,
    rb: u32,
}

fn field(w: u32, shift: u32, bits: u32) -> u32 {
    (w >> shift) & ((1 << bits) - 1)
}

fn fields(w: u32, form: Form) -> Fields {
    let vd128 = field(w, 21, 5) | field(w, 2, 2) << 5;
    let va128 = field(w, 16, 5) | field(w, 5, 1) << 5 | field(w, 10, 1) << 6;
    let vb128 = field(w, 11, 5) | field(w, 0, 2) << 5;
    let classic = Fields {
        vd: field(w, 21, 5),
        va: field(w, 16, 5),
        vb: field(w, 11, 5),
        vc: field(w, 6, 5),
        imm: field(w, 16, 5),
        rc: w & 0x400 != 0,
        ra: field(w, 16, 5),
        rb: field(w, 11, 5),
        ..Fields::default()
    };
    let wide = Fields { vd: vd128, va: va128, vb: vb128, ..Fields::default() };
    match form {
        Form::Vx | Form::Va | Form::X => classic,
        Form::Vc => classic,
        Form::Vx128 => wide,
        Form::Vx128Mem => Fields { vd: vd128, ra: field(w, 16, 5), rb: field(w, 11, 5), ..Fields::default() },
        Form::Vx128Perm => Fields { vc: field(w, 6, 3), ..wide },
        Form::Vx128Imm => Fields { vd: vd128, vb: vb128, imm: field(w, 16, 5), ..Fields::default() },
        Form::Vx128Rot => {
            Fields { vd: vd128, vb: vb128, imm: field(w, 16, 5), z: field(w, 6, 2), ..Fields::default() }
        }
        Form::Vx128Shift => Fields { imm: field(w, 6, 4), ..wide },
        Form::Vx128Swizzle => {
            Fields { vd: vd128, vb: vb128, imm: field(w, 16, 5) | field(w, 6, 3) << 5, ..Fields::default() }
        }
        Form::Vx128Rc => Fields { rc: w & 0x40 != 0, ..wide },
    }
}

fn lane(bits: u32) -> Lane {
    Lane::from_bits(bits).unwrap_or(Lane::SCALAR)
}

fn sext5(v: u32) -> i64 {
    ((v as i64) << 59) >> 59
}

#[derive(Clone, Copy)]
enum Src {
    A(u32),
    B(u32),
}

#[derive(Clone, Copy)]
enum Mem {
    Plain,
    Left,
    Right,
}

impl Lifter<'_, '_, '_, '_> {
    pub(crate) fn exec_vmx(&mut self) -> R {
        let w = self.ins.w;
        let op = decode(w).ok_or(Unsupported)?;
        let f = fields(w, op.form());
        self.vmx(op, f)
    }

    fn v(&mut self, n: u32) -> Inst {
        self.b.get_reg(regs::vr(n))
    }

    fn sv(&mut self, n: u32, value: Inst) {
        self.b.set_reg(regs::vr(n), value);
    }

    fn v128(&mut self, value: u128) -> Inst {
        self.b.const_value(&Value::from_limbs(Ty::I128, &[value as u64, (value >> 64) as u64]))
    }

    fn splat(&mut self, bits: u32, value: u64) -> Inst {
        let mut out = 0u128;
        let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        for k in 0..128 / bits {
            out |= u128::from(value & mask) << (k * bits);
        }
        self.v128(out)
    }

    fn splat_f32(&mut self, value: f32) -> Inst {
        self.splat(32, u64::from(value.to_bits()))
    }

    fn lanes2(&mut self, op: Op, kind: u8, bits: u32, f: Fields) {
        let a = self.v(f.va);
        let b = self.v(f.vb);
        let r = self.b.vbinary_kind(op, kind, lane(bits), a, b);
        self.sv(f.vd, r);
    }

    fn lanes1(&mut self, op: Op, kind: u8, bits: u32, vd: u32, vb: u32) {
        let b = self.v(vb);
        let ty = self.b.ty(b);
        let r = self.b.emit(InstData::unary(op, Sub::new(kind, lane(bits)), ty, b, 0));
        self.sv(vd, r);
    }

    fn bitwise(&mut self, op: Op, f: Fields, complement_b: bool, complement_result: bool) {
        let a = self.v(f.va);
        let b = self.v(f.vb);
        let b = if complement_b { self.b.not(b) } else { b };
        let r = match op {
            Op::And => self.b.and(a, b),
            Op::Or => self.b.or(a, b),
            _ => self.b.xor(a, b),
        };
        let r = if complement_result { self.b.not(r) } else { r };
        self.sv(f.vd, r);
    }

    fn shift_lanes(&mut self, op: Op, bits: u32, f: Fields) {
        let a = self.v(f.va);
        let b = self.v(f.vb);
        let mask = self.splat(bits, u64::from(bits - 1));
        let count = self.b.and(b, mask);
        let r = self.b.vbinary(op, lane(bits), a, count);
        self.sv(f.vd, r);
    }

    fn average(&mut self, bits: u32, signed: bool, f: Fields) {
        let a = self.v(f.va);
        let b = self.v(f.vb);
        let either = self.b.or(a, b);
        let differ = self.b.xor(a, b);
        let one = self.splat(bits, 1);
        let shift = if signed { Op::AShr } else { Op::LShr };
        let half = self.b.vbinary(shift, lane(bits), differ, one);
        let r = self.b.vbinary(Op::Sub, lane(bits), either, half);
        self.sv(f.vd, r);
    }

    fn vcompare(&mut self, op: Op, kind: u8, bits: u32, f: Fields) {
        let a = self.v(f.va);
        let b = self.v(f.vb);
        let r = self.b.vbinary_kind(op, kind, lane(bits), a, b);
        self.sv(f.vd, r);
        if f.rc {
            self.record_mask(r);
        }
    }

    fn record_mask(&mut self, mask: Inst) {
        let ones = self.v128(u128::MAX);
        let zero = self.v128(0);
        let all = self.b.icmp(IntCC::Eq, mask, ones);
        let none = self.b.icmp(IntCC::Eq, mask, zero);
        let f = self.b.iconst(Ty::I1, 0);
        let base = 6 * 4;
        self.b.set_reg(regs::crbit(base), all);
        self.b.set_reg(regs::crbit(base + 1), f);
        self.b.set_reg(regs::crbit(base + 2), none);
        self.b.set_reg(regs::crbit(base + 3), f);
    }

    fn permute(&mut self, bits: u32, a: Inst, b: Inst, elements: &[Src]) -> Inst {
        let n = 128 / bits;
        let mut table = [0u8; 16];
        for (i, &src) in elements.iter().enumerate() {
            let slot = (n - 1 - i as u32) as usize;
            table[slot] = match src {
                Src::A(j) => (n - 1 - j) as u8,
                Src::B(j) => (n + n - 1 - j) as u8,
            };
        }
        self.b.shuffle(lane(bits), a, b, &table[..n as usize])
    }

    fn merge(&mut self, bits: u32, high: bool, f: Fields) {
        let n = 128 / bits;
        let start = if high { 0 } else { n / 2 };
        let elements: Vec<Src> =
            (0..n).map(|i| if i % 2 == 0 { Src::A(start + i / 2) } else { Src::B(start + i / 2) }).collect();
        let a = self.v(f.va);
        let b = self.v(f.vb);
        let r = self.permute(bits, a, b, &elements);
        self.sv(f.vd, r);
    }

    fn splat_element(&mut self, bits: u32, vd: u32, vb: u32, index: u32) {
        let n = 128 / bits;
        let elements: Vec<Src> = (0..n).map(|_| Src::A(index % n)).collect();
        let b = self.v(vb);
        let r = self.permute(bits, b, b, &elements);
        self.sv(vd, r);
    }

    fn splat_immediate(&mut self, bits: u32, vd: u32, imm: u32) {
        let r = self.splat(bits, sext5(imm) as u64);
        self.sv(vd, r);
    }

    fn fma(&mut self, a: Inst, b: Inst, c: Inst, negate_addend: bool, negate_result: bool) -> Inst {
        let sub = Sub::lane_only(Lane::X32);
        let c = if negate_addend { self.b.emit(InstData::unary(Op::FNeg, sub, Ty::I128, c, 0)) } else { c };
        let r = self.b.emit(InstData::ternary(Op::FMulAdd, sub, Ty::I128, a, b, c));
        if negate_result { self.b.emit(InstData::unary(Op::FNeg, sub, Ty::I128, r, 0)) } else { r }
    }

    fn convert_to_float(&mut self, signed: bool, vd: u32, vb: u32, scale: u32) {
        let b = self.v(vb);
        let op = if signed { Op::SIToF } else { Op::UIToF };
        let mut r = self.b.vcast(op, 0, Lane::X32, Ty::I128, b);
        if scale != 0 {
            let k = self.splat_f32(f32::powi(2.0, -(scale as i32)));
            r = self.b.vbinary(Op::FMul, Lane::X32, r, k);
        }
        self.sv(vd, r);
    }

    fn convert_to_int(&mut self, signed: bool, vd: u32, vb: u32, scale: u32) {
        let mut b = self.v(vb);
        if scale != 0 {
            let k = self.splat_f32(f32::powi(2.0, scale as i32));
            b = self.b.vbinary(Op::FMul, Lane::X32, b, k);
        }
        let mode = FToIMode { round: RoundMode::TowardZero, saturate: true };
        let op = if signed { Op::FToSI } else { Op::FToUI };
        let conv = self.b.vcast(op, mode.raw(), Lane::X32, Ty::I128, b);
        let nan = self.b.vbinary_kind(Op::FCmp, FloatCC::Uno as u8, Lane::X32, b, b);
        let zero = self.v128(0);
        let r = self.b.vselect(Lane::X32, nan, zero, conv);
        self.sv(vd, r);
    }

    fn pack(&mut self, from: u32, op: Op, f: Fields) {
        let to = from / 2;
        let a = self.v(f.va);
        let b = self.v(f.vb);
        let high = self.b.vcast(op, 0, lane(to), Ty::I64, a);
        let low = self.b.vcast(op, 0, lane(to), Ty::I64, b);
        let r = self.b.concat(high, low);
        self.sv(f.vd, r);
    }

    fn unpack(&mut self, to: u32, high: bool, vd: u32, vb: u32) {
        let b = self.v(vb);
        let half = if high { self.b.extract(Ty::I64, b, 64) } else { self.b.trunc(Ty::I64, b) };
        let r = self.b.vcast(Op::SExt, 0, lane(to), Ty::I128, half);
        self.sv(vd, r);
    }

    fn multiply_halves(&mut self, bits: u32, even: bool, signed: bool, f: Fields) {
        let wide = bits * 2;
        let a = self.v(f.va);
        let b = self.v(f.vb);
        let pick = |me: &mut Self, v: Inst| -> Inst {
            let k = me.splat(wide, u64::from(bits));
            let shift = if signed { Op::AShr } else { Op::LShr };
            if even {
                me.b.vbinary(shift, lane(wide), v, k)
            } else {
                let up = me.b.vbinary(Op::Shl, lane(wide), v, k);
                me.b.vbinary(shift, lane(wide), up, k)
            }
        };
        let x = pick(self, a);
        let y = pick(self, b);
        let r = self.b.vbinary(Op::Mul, lane(wide), x, y);
        self.sv(f.vd, r);
    }

    fn dot(&mut self, f: Fields, count: u32) {
        let a = self.v(f.va);
        let b = self.v(f.vb);
        let p = self.b.vbinary(Op::FMul, Lane::X32, a, b);
        let mut sum = None;
        for e in 0..count {
            let x = self.b.extract(Ty::I32, p, (3 - e) * 32);
            sum = Some(match sum {
                None => x,
                Some(s) => self.b.fadd(s, x),
            });
        }
        let Some(s) = sum else { return };
        let wide = self.b.zext(Ty::I128, s);
        let elements = [Src::A(3); 4];
        let r = self.permute(32, wide, wide, &elements);
        self.sv(f.vd, r);
    }

    fn vector_ea(&mut self, f: Fields) -> Inst {
        let base = self.base32(f.ra);
        let index = self.b.get_reg(regs::gpr(f.rb));
        let index = if f.rb & 31 == 1 { index } else { self.b.trunc(Ty::I32, index) };
        self.b.add(base, index)
    }

    fn aligned(&mut self, ea: Inst) -> Inst {
        let mask = self.b.iconst(Ty::I32, 0xffff_fff0);
        self.b.and(ea, mask)
    }

    fn byte_offset(&mut self, ea: Inst) -> Inst {
        let mask = self.b.iconst(Ty::I32, 15);
        let sh = self.b.and(ea, mask);
        self.b.zext(Ty::I128, sh)
    }

    fn load_vector(&mut self, f: Fields, kind: Mem) {
        let ea = self.vector_ea(f);
        let at = self.aligned(ea);
        let q = self.b.load(Ty::I128, at);
        let r = match kind {
            Mem::Plain => q,
            Mem::Left => {
                let sh = self.byte_offset(ea);
                let eight = self.v128(3);
                let bits = self.b.shl(sh, eight);
                self.b.shl(q, bits)
            }
            Mem::Right => {
                let sh = self.byte_offset(ea);
                let eight = self.v128(3);
                let bits = self.b.shl(sh, eight);
                let full = self.v128(128);
                let down = self.b.sub(full, bits);
                let shifted = self.b.lshr(q, down);
                let zero = self.v128(0);
                let empty = self.b.icmp(IntCC::Eq, sh, zero);
                self.b.select(empty, zero, shifted)
            }
        };
        self.sv(f.vd, r);
    }

    fn store_vector(&mut self, f: Fields, kind: Mem) {
        let ea = self.vector_ea(f);
        let at = self.aligned(ea);
        let v = self.v(f.vd);
        match kind {
            Mem::Plain => {
                self.b.store(at, v);
            }
            Mem::Left | Mem::Right => {
                let sh = self.byte_offset(ea);
                let eight = self.v128(3);
                let bits = self.b.shl(sh, eight);
                let ones = self.v128(u128::MAX);
                let old = self.b.load(Ty::I128, at);
                let (mask, moved) = if matches!(kind, Mem::Left) {
                    (self.b.lshr(ones, bits), self.b.lshr(v, bits))
                } else {
                    let full = self.v128(128);
                    let up = self.b.sub(full, bits);
                    let keep = self.b.lshr(ones, bits);
                    let zero = self.v128(0);
                    let empty = self.b.icmp(IntCC::Eq, sh, zero);
                    let mask = self.b.not(keep);
                    let mask = self.b.select(empty, zero, mask);
                    let moved = self.b.shl(v, up);
                    (mask, moved)
                };
                let kept = self.b.not(mask);
                let kept = self.b.and(old, kept);
                let part = self.b.and(moved, mask);
                let r = self.b.or(kept, part);
                self.b.store(at, r);
            }
        }
    }

    fn store_element(&mut self, f: Fields, bits: u32) {
        let ea = self.vector_ea(f);
        let align = self.b.iconst(Ty::I32, u64::from(!(bits / 8 - 1)));
        let at = self.b.and(ea, align);
        let mask = self.b.iconst(Ty::I32, u64::from(15 & !(bits / 8 - 1)));
        let offset = self.b.and(ea, mask);
        let top = self.b.iconst(Ty::I32, u64::from(16 - bits / 8));
        let from_low = self.b.sub(top, offset);
        let three = self.b.iconst(Ty::I32, 3);
        let shift = self.b.shl(from_low, three);
        let shift = self.b.zext(Ty::I128, shift);
        let v = self.v(f.vd);
        let moved = self.b.lshr(v, shift);
        let ty = Ty::new(bits).unwrap_or(Ty::I32);
        let element = self.b.trunc(ty, moved);
        self.b.store(at, element);
    }

    fn load_shift_control(&mut self, f: Fields, left: bool) {
        let ea = self.vector_ea(f);
        let low = self.b.trunc(Ty::I8, ea);
        let mask = self.b.iconst(Ty::I8, 15);
        let sh = self.b.and(low, mask);
        let wide = self.b.zext(Ty::I128, sh);
        let all = self.b.shuffle(Lane::X8, wide, wide, &[0; 16]);
        let r = if left {
            let base = self.v128(0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0f);
            self.b.vbinary(Op::Add, Lane::X8, base, all)
        } else {
            let base = self.v128(0x1011_1213_1415_1617_1819_1a1b_1c1d_1e1f);
            self.b.vbinary(Op::Sub, Lane::X8, base, all)
        };
        self.sv(f.vd, r);
    }

    fn whole_shift(&mut self, f: Fields, left: bool, octets: bool) {
        let a = self.v(f.va);
        let b = self.v(f.vb);
        let low = self.b.trunc(Ty::I8, b);
        let mask = self.b.iconst(Ty::I8, if octets { 0x78 } else { 7 });
        let count = self.b.and(low, mask);
        let count = self.b.zext(Ty::I128, count);
        let r = if left { self.b.shl(a, count) } else { self.b.lshr(a, count) };
        self.sv(f.vd, r);
    }

    pub(crate) fn intrinsic(&mut self, id: u32, args: &[Inst]) -> Inst {
        self.class = Class::Intrinsic;
        self.b.intrinsic(id, args)
    }

    fn intrinsic_vector(&mut self, id: u32, vd: u32, args: &[Inst]) {
        let call = self.intrinsic(id, args);
        let r = self.b.result(call, 0);
        self.sv(vd, r);
    }

    fn vmx(&mut self, op: Vop, f: Fields) -> R {
        use Op::*;
        use Vop::*;
        match op {
            Lvx | Lvxl | Lvx128 | Lvxl128 | Lvebx | Lvehx | Lvewx | Lvewx128 => {
                self.load_vector(f, Mem::Plain)
            }
            Stvx | Stvxl | Stvx128 | Stvxl128 => self.store_vector(f, Mem::Plain),
            Lvlx | Lvlxl | Lvlx128 | Lvlxl128 => self.load_vector(f, Mem::Left),
            Lvrx | Lvrxl | Lvrx128 | Lvrxl128 => self.load_vector(f, Mem::Right),
            Stvlx | Stvlxl | Stvlx128 | Stvlxl128 => self.store_vector(f, Mem::Left),
            Stvrx | Stvrxl | Stvrx128 | Stvrxl128 => self.store_vector(f, Mem::Right),
            Stvebx => self.store_element(f, 8),
            Stvehx => self.store_element(f, 16),
            Stvewx | Stvewx128 => self.store_element(f, 32),
            Lvsl | Lvsl128 => self.load_shift_control(f, true),
            Lvsr | Lvsr128 => self.load_shift_control(f, false),

            Vaddubm => self.lanes2(Add, 0, 8, f),
            Vadduhm => self.lanes2(Add, 0, 16, f),
            Vadduwm => self.lanes2(Add, 0, 32, f),
            Vsububm => self.lanes2(Sub, 0, 8, f),
            Vsubuhm => self.lanes2(Sub, 0, 16, f),
            Vsubuwm => self.lanes2(Sub, 0, 32, f),
            Vaddubs => self.lanes2(AddSatU, 0, 8, f),
            Vadduhs => self.lanes2(AddSatU, 0, 16, f),
            Vadduws => self.lanes2(AddSatU, 0, 32, f),
            Vaddsbs => self.lanes2(AddSatS, 0, 8, f),
            Vaddshs => self.lanes2(AddSatS, 0, 16, f),
            Vaddsws => self.lanes2(AddSatS, 0, 32, f),
            Vsububs => self.lanes2(SubSatU, 0, 8, f),
            Vsubuhs => self.lanes2(SubSatU, 0, 16, f),
            Vsubuws => self.lanes2(SubSatU, 0, 32, f),
            Vsubsbs => self.lanes2(SubSatS, 0, 8, f),
            Vsubshs => self.lanes2(SubSatS, 0, 16, f),
            Vsubsws => self.lanes2(SubSatS, 0, 32, f),
            Vmaxub => self.lanes2(UMax, 0, 8, f),
            Vmaxuh => self.lanes2(UMax, 0, 16, f),
            Vmaxuw => self.lanes2(UMax, 0, 32, f),
            Vmaxsb => self.lanes2(SMax, 0, 8, f),
            Vmaxsh => self.lanes2(SMax, 0, 16, f),
            Vmaxsw => self.lanes2(SMax, 0, 32, f),
            Vminub => self.lanes2(UMin, 0, 8, f),
            Vminuh => self.lanes2(UMin, 0, 16, f),
            Vminuw => self.lanes2(UMin, 0, 32, f),
            Vminsb => self.lanes2(SMin, 0, 8, f),
            Vminsh => self.lanes2(SMin, 0, 16, f),
            Vminsw => self.lanes2(SMin, 0, 32, f),
            Vavgub => self.average(8, false, f),
            Vavguh => self.average(16, false, f),
            Vavguw => self.average(32, false, f),
            Vavgsb => self.average(8, true, f),
            Vavgsh => self.average(16, true, f),
            Vavgsw => self.average(32, true, f),
            Vaddcuw => {
                let a = self.v(f.va);
                let b = self.v(f.vb);
                let sum = self.b.vbinary(Add, Lane::X32, a, b);
                let carry = self.b.vbinary_kind(ICmp, IntCC::Ult as u8, Lane::X32, sum, a);
                let one = self.splat(32, 1);
                let r = self.b.and(carry, one);
                self.sv(f.vd, r);
            }
            Vsubcuw => {
                let a = self.v(f.va);
                let b = self.v(f.vb);
                let borrow_free = self.b.vbinary_kind(ICmp, IntCC::Uge as u8, Lane::X32, a, b);
                let one = self.splat(32, 1);
                let r = self.b.and(borrow_free, one);
                self.sv(f.vd, r);
            }

            Vand | Vand128 => self.bitwise(And, f, false, false),
            Vandc | Vandc128 => self.bitwise(And, f, true, false),
            Vor | Vor128 => self.bitwise(Or, f, false, false),
            Vxor | Vxor128 => self.bitwise(Xor, f, false, false),
            Vnor | Vnor128 => self.bitwise(Or, f, false, true),
            Vsel | Vsel128 => {
                let mask_reg = if op == Vsel { f.vc } else { f.vd };
                let a = self.v(f.va);
                let b = self.v(f.vb);
                let m = self.v(mask_reg);
                let picked = self.b.and(b, m);
                let inverse = self.b.not(m);
                let kept = self.b.and(a, inverse);
                let r = self.b.or(picked, kept);
                self.sv(f.vd, r);
            }

            Vslb => self.shift_lanes(Shl, 8, f),
            Vslh => self.shift_lanes(Shl, 16, f),
            Vslw | Vslw128 => self.shift_lanes(Shl, 32, f),
            Vsrb => self.shift_lanes(LShr, 8, f),
            Vsrh => self.shift_lanes(LShr, 16, f),
            Vsrw | Vsrw128 => self.shift_lanes(LShr, 32, f),
            Vsrab => self.shift_lanes(AShr, 8, f),
            Vsrah => self.shift_lanes(AShr, 16, f),
            Vsraw | Vsraw128 => self.shift_lanes(AShr, 32, f),
            Vrlb => self.shift_lanes(Rol, 8, f),
            Vrlh => self.shift_lanes(Rol, 16, f),
            Vrlw | Vrlw128 => self.shift_lanes(Rol, 32, f),
            Vsl => self.whole_shift(f, true, false),
            Vsr => self.whole_shift(f, false, false),
            Vslo | Vslo128 => self.whole_shift(f, true, true),
            Vsro | Vsro128 => self.whole_shift(f, false, true),

            Vcmpequb => self.vcompare(ICmp, IntCC::Eq as u8, 8, f),
            Vcmpequh => self.vcompare(ICmp, IntCC::Eq as u8, 16, f),
            Vcmpequw | Vcmpequw128 => self.vcompare(ICmp, IntCC::Eq as u8, 32, f),
            Vcmpgtub => self.vcompare(ICmp, IntCC::Ugt as u8, 8, f),
            Vcmpgtuh => self.vcompare(ICmp, IntCC::Ugt as u8, 16, f),
            Vcmpgtuw => self.vcompare(ICmp, IntCC::Ugt as u8, 32, f),
            Vcmpgtsb => self.vcompare(ICmp, IntCC::Sgt as u8, 8, f),
            Vcmpgtsh => self.vcompare(ICmp, IntCC::Sgt as u8, 16, f),
            Vcmpgtsw => self.vcompare(ICmp, IntCC::Sgt as u8, 32, f),
            Vcmpeqfp | Vcmpeqfp128 => self.vcompare(FCmp, FloatCC::Oeq as u8, 32, f),
            Vcmpgefp | Vcmpgefp128 => self.vcompare(FCmp, FloatCC::Oge as u8, 32, f),
            Vcmpgtfp | Vcmpgtfp128 => self.vcompare(FCmp, FloatCC::Ogt as u8, 32, f),

            Vaddfp | Vaddfp128 => self.lanes2(FAdd, 0, 32, f),
            Vsubfp | Vsubfp128 => self.lanes2(FSub, 0, 32, f),
            Vmulfp128 => self.lanes2(FMul, 0, 32, f),
            Vmaxfp | Vmaxfp128 => self.lanes2(FMax, MinMaxKind::Ieee as u8, 32, f),
            Vminfp | Vminfp128 => self.lanes2(FMin, MinMaxKind::Ieee as u8, 32, f),
            Vmaddfp => {
                let (a, b, c) = (self.v(f.va), self.v(f.vc), self.v(f.vb));
                let r = self.fma(a, b, c, false, false);
                self.sv(f.vd, r);
            }
            Vnmsubfp => {
                let (a, b, c) = (self.v(f.va), self.v(f.vc), self.v(f.vb));
                let r = self.fma(a, b, c, true, true);
                self.sv(f.vd, r);
            }
            Vmaddfp128 => {
                let (a, b, c) = (self.v(f.va), self.v(f.vb), self.v(f.vd));
                let r = self.fma(a, b, c, false, false);
                self.sv(f.vd, r);
            }
            Vmaddcfp128 => {
                let (a, b, c) = (self.v(f.va), self.v(f.vd), self.v(f.vb));
                let r = self.fma(a, b, c, false, false);
                self.sv(f.vd, r);
            }
            Vnmsubfp128 => {
                let (a, b, c) = (self.v(f.va), self.v(f.vb), self.v(f.vd));
                let r = self.fma(a, b, c, true, true);
                self.sv(f.vd, r);
            }
            Vmsum3fp128 => self.dot(f, 3),
            Vmsum4fp128 => self.dot(f, 4),
            Vrefp | Vrefp128 => {
                let b = self.v(f.vb);
                let one = self.splat_f32(1.0);
                let r = self.b.vbinary(FDiv, Lane::X32, one, b);
                self.sv(f.vd, r);
            }
            Vrsqrtefp | Vrsqrtefp128 => {
                let b = self.v(f.vb);
                let root = self.b.vunary(FSqrt, Lane::X32, b);
                let one = self.splat_f32(1.0);
                let r = self.b.vbinary(FDiv, Lane::X32, one, root);
                self.sv(f.vd, r);
            }
            Vrfin | Vrfin128 => self.lanes1(FRound, RoundMode::NearestEven as u8, 32, f.vd, f.vb),
            Vrfiz | Vrfiz128 => self.lanes1(FRound, RoundMode::TowardZero as u8, 32, f.vd, f.vb),
            Vrfip | Vrfip128 => self.lanes1(FRound, RoundMode::Up as u8, 32, f.vd, f.vb),
            Vrfim | Vrfim128 => self.lanes1(FRound, RoundMode::Down as u8, 32, f.vd, f.vb),
            Vcfsx => self.convert_to_float(true, f.vd, f.vb, f.imm),
            Vcfux => self.convert_to_float(false, f.vd, f.vb, f.imm),
            Vcsxwfp128 => self.convert_to_float(true, f.vd, f.vb, f.imm),
            Vcuxwfp128 => self.convert_to_float(false, f.vd, f.vb, f.imm),
            Vctsxs => self.convert_to_int(true, f.vd, f.vb, f.imm),
            Vctuxs => self.convert_to_int(false, f.vd, f.vb, f.imm),
            Vcfpsxws128 => self.convert_to_int(true, f.vd, f.vb, f.imm),
            Vcfpuxws128 => self.convert_to_int(false, f.vd, f.vb, f.imm),

            Vmrghb => self.merge(8, true, f),
            Vmrghh => self.merge(16, true, f),
            Vmrghw | Vmrghw128 => self.merge(32, true, f),
            Vmrglb => self.merge(8, false, f),
            Vmrglh => self.merge(16, false, f),
            Vmrglw | Vmrglw128 => self.merge(32, false, f),
            Vspltb => self.splat_element(8, f.vd, f.vb, f.imm),
            Vsplth => self.splat_element(16, f.vd, f.vb, f.imm),
            Vspltw | Vspltw128 => self.splat_element(32, f.vd, f.vb, f.imm),
            Vspltisb => self.splat_immediate(8, f.vd, f.imm),
            Vspltish => self.splat_immediate(16, f.vd, f.imm),
            Vspltisw | Vspltisw128 => self.splat_immediate(32, f.vd, f.imm),
            Vsldoi | Vsldoi128 => {
                let sh = if op == Vsldoi { f.vc & 15 } else { f.imm };
                let elements: Vec<Src> =
                    (0..16).map(|i| if i + sh < 16 { Src::A(i + sh) } else { Src::B(i + sh - 16) }).collect();
                let a = self.v(f.va);
                let b = self.v(f.vb);
                let r = self.permute(8, a, b, &elements);
                self.sv(f.vd, r);
            }
            Vpermwi128 => {
                let elements: Vec<Src> = (0..4).map(|k| Src::A((f.imm >> (6 - 2 * k)) & 3)).collect();
                let b = self.v(f.vb);
                let r = self.permute(32, b, b, &elements);
                self.sv(f.vd, r);
            }
            Vrlimi128 => {
                let elements: Vec<Src> = (0..4)
                    .map(|k| if (f.imm >> (3 - k)) & 1 != 0 { Src::A((k + f.z) % 4) } else { Src::B(k) })
                    .collect();
                let b = self.v(f.vb);
                let d = self.v(f.vd);
                let r = self.permute(32, b, d, &elements);
                self.sv(f.vd, r);
            }

            Vpkuhum | Vpkuhum128 => self.pack(16, Trunc, f),
            Vpkuwum | Vpkuwum128 => self.pack(32, Trunc, f),
            Vpkuhus | Vpkuhus128 => self.pack(16, TruncSatU, f),
            Vpkuwus | Vpkuwus128 => self.pack(32, TruncSatU, f),
            Vpkshss | Vpkshss128 => self.pack(16, TruncSatS, f),
            Vpkswss | Vpkswss128 => self.pack(32, TruncSatS, f),
            Vpkshus | Vpkshus128 => self.pack(16, TruncSatSU, f),
            Vpkswus | Vpkswus128 => self.pack(32, TruncSatSU, f),
            Vupkhsb => self.unpack(16, true, f.vd, f.vb),
            Vupklsb => self.unpack(16, false, f.vd, f.vb),
            Vupkhsh => self.unpack(32, true, f.vd, f.vb),
            Vupklsh => self.unpack(32, false, f.vd, f.vb),
            Vupkhsb128 => self.unpack(if f.va == 0x60 { 32 } else { 16 }, true, f.vd, f.vb),
            Vupklsb128 => self.unpack(if f.va == 0x60 { 32 } else { 16 }, false, f.vd, f.vb),

            Vmuleub => self.multiply_halves(8, true, false, f),
            Vmulesb => self.multiply_halves(8, true, true, f),
            Vmuleuh => self.multiply_halves(16, true, false, f),
            Vmulesh => self.multiply_halves(16, true, true, f),
            Vmuloub => self.multiply_halves(8, false, false, f),
            Vmulosb => self.multiply_halves(8, false, true, f),
            Vmulouh => self.multiply_halves(16, false, false, f),
            Vmulosh => self.multiply_halves(16, false, true, f),

            Mfvscr => {
                let s = self.b.get_reg(VSCR);
                let r = self.b.zext(Ty::I128, s);
                self.sv(f.vd, r);
            }
            Mtvscr => {
                let b = self.v(f.vb);
                let r = self.b.trunc(Ty::I32, b);
                self.b.set_reg(VSCR, r);
            }
            Vperm | Vperm128 => {
                let (a, b, c) = (self.v(f.va), self.v(f.vb), self.v(f.vc));
                self.intrinsic_vector(intrinsics::VPERM, f.vd, &[a, b, c]);
            }
            Vpkd3d128 => {
                let (d, b) = (self.v(f.vd), self.v(f.vb));
                let k = self.b.iconst(Ty::I32, u64::from(f.imm | f.z << 5));
                self.intrinsic_vector(intrinsics::VPKD3D, f.vd, &[d, b, k]);
            }
            Vupkd3d128 => {
                let b = self.v(f.vb);
                let k = self.b.iconst(Ty::I32, u64::from(f.imm));
                self.intrinsic_vector(intrinsics::VUPKD3D, f.vd, &[b, k]);
            }
            Vexptefp | Vexptefp128 => {
                let b = self.v(f.vb);
                self.intrinsic_vector(intrinsics::VEXPTEFP, f.vd, &[b]);
            }
            Vlogefp | Vlogefp128 => {
                let b = self.v(f.vb);
                self.intrinsic_vector(intrinsics::VLOGEFP, f.vd, &[b]);
            }
            _ => return Err(Unsupported),
        }
        Ok(())
    }
}
