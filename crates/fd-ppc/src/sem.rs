use fd_ir::{FToIMode, FloatCC, Inst, IntCC, RoundMode, Ty, UndefReason};

use crate::lift::Lifter;
use crate::regs::{self, CA, CTR, FPSCR, LR, MSR, SO};

pub(crate) struct Unsupported;

type R = Result<(), Unsupported>;

pub const XENON_ADDRESS_HIGH: u32 = 0x8000;

fn mask64(mb: u32, me: u32) -> u64 {
    let begin = u64::MAX >> mb;
    let end = u64::MAX << (63 - me);
    if mb <= me { begin & end } else { begin | end }
}

impl Lifter<'_, '_, '_, '_> {
    fn g(&mut self, n: u32) -> Inst {
        let v = self.b.get_reg(regs::gpr(n));
        if n & 31 == 1 { self.b.zext(Ty::I64, v) } else { v }
    }

    fn s(&mut self, n: u32, v: Inst) {
        let v = if n & 31 == 1 && self.b.ty(v) != Ty::I32 { self.b.trunc(Ty::I32, v) } else { v };
        self.b.set_reg(regs::gpr(n), v);
    }

    pub(crate) fn base32(&mut self, n: u32) -> Inst {
        match n & 31 {
            0 => self.k(Ty::I32, 0),
            1 => self.b.get_reg(regs::R1),
            _ => {
                let v = self.b.get_reg(regs::gpr(n));
                self.b.trunc(Ty::I32, v)
            }
        }
    }

    pub(crate) fn offset32(&mut self, base: Inst, d: i64) -> Inst {
        let d = self.k(Ty::I32, u64::from(d as u32));
        self.b.add(base, d)
    }

    fn ra0(&mut self, n: u32) -> Inst {
        if n == 0 { self.c(0) } else { self.g(n) }
    }

    fn fr(&mut self, n: u32) -> Inst {
        self.b.get_reg(regs::fpr(n))
    }

    fn fs(&mut self, n: u32, v: Inst) {
        self.b.set_reg(regs::fpr(n), v);
    }

    fn lo(&mut self, v: Inst) -> Inst {
        self.b.trunc(Ty::I32, v)
    }

    fn zx(&mut self, v: Inst) -> Inst {
        self.b.zext(Ty::I64, v)
    }

    fn sx(&mut self, v: Inst) -> Inst {
        self.b.sext(Ty::I64, v)
    }

    fn k(&mut self, ty: Ty, v: u64) -> Inst {
        self.b.iconst(ty, v)
    }

    fn load_be(&mut self, ty: Ty, addr: Inst) -> Inst {
        self.b.load(ty, addr)
    }

    fn store_be(&mut self, addr: Inst, v: Inst) {
        self.b.store(addr, v);
    }

    fn load_reversed(&mut self, ty: Ty, addr: Inst) -> Inst {
        let v = self.b.load(ty, addr);
        if ty.bits() > 8 { self.b.bswap(v) } else { v }
    }

    fn store_reversed(&mut self, addr: Inst, v: Inst) {
        let ty = self.b.ty(v);
        let v = if ty.bits() > 8 { self.b.bswap(v) } else { v };
        self.b.store(addr, v);
    }

    fn so(&mut self) -> Inst {
        self.b.get_reg(SO)
    }

    fn set_cr(&mut self, field: u32, lt: Inst, gt: Inst, eq: Inst, so: Inst) {
        let base = field * 4;
        self.b.set_reg(regs::crbit(base), lt);
        self.b.set_reg(regs::crbit(base + 1), gt);
        self.b.set_reg(regs::crbit(base + 2), eq);
        self.b.set_reg(regs::crbit(base + 3), so);
    }

    fn compare(&mut self, field: u32, a: Inst, b: Inst, signed: bool) {
        let (l, g) = if signed { (IntCC::Slt, IntCC::Sgt) } else { (IntCC::Ult, IntCC::Ugt) };
        let lt = self.b.icmp(l, a, b);
        let gt = self.b.icmp(g, a, b);
        let eq = self.b.icmp(IntCC::Eq, a, b);
        let so = self.so();
        self.set_cr(field, lt, gt, eq, so);
    }

    fn record(&mut self, v: Inst) {
        let zero = self.c(0);
        self.compare(0, v, zero, true);
    }

    fn rc_record(&mut self, v: Inst) {
        if self.ins.rc() {
            self.record(v);
        }
    }

    fn ea_d(&mut self) -> Inst {
        let base = self.base32(self.ins.ra());
        self.offset32(base, self.ins.simm())
    }

    fn ea_ds(&mut self) -> Inst {
        let base = self.base32(self.ins.ra());
        self.offset32(base, self.ins.ds())
    }

    fn ea_x(&mut self) -> Inst {
        let base = self.base32(self.ins.ra());
        let index = self.g(self.ins.rb());
        if self.load_va == Some(self.ins.va) {
            let shift = self.c(self.load_shift as u64);
            let scaled = self.b.lshr(index, shift);
            self.selector = Some(self.b.trunc(Ty::I32, scaled));
        }
        let index = self.b.trunc(Ty::I32, index);
        self.b.add(base, index)
    }

    fn update(&mut self, ea: Inst) {
        let ra = self.ins.ra();
        if ra == 1 {
            self.b.set_reg(regs::R1, ea);
        } else {
            let wide = self.zx(ea);
            self.s(ra, wide);
        }
    }

    fn load_int(&mut self, ty: Ty, ea: Inst, signed: bool, swap: bool) -> Inst {
        let v = if swap { self.load_be(ty, ea) } else { self.load_reversed(ty, ea) };
        if ty == Ty::I64 {
            v
        } else if signed {
            self.sx(v)
        } else {
            self.zx(v)
        }
    }

    fn rot32(&mut self, v: Inst, n: Inst) -> Inst {
        let low = self.lo(v);
        let rotated = self.b.rol(low, n);
        let wide = self.zx(rotated);
        let c32 = self.c(32);
        let high = self.b.shl(wide, c32);
        self.b.or(high, wide)
    }

    fn branch_cond_inner(&mut self, bo: u32, bi: u32) -> Inst {
        let mut cond: Option<Inst> = None;
        if bo & 4 == 0 {
            let ctr = self.b.get_reg(CTR);
            let one = self.c(1);
            let dec = self.b.sub(ctr, one);
            self.b.set_reg(CTR, dec);
            let zero = self.c(0);
            let cc = if bo & 2 != 0 { IntCC::Eq } else { IntCC::Ne };
            cond = Some(self.b.icmp(cc, dec, zero));
        }
        if bo & 0x10 == 0 {
            let bit = self.b.get_reg(regs::crbit(bi));
            let test = if bo & 8 != 0 { bit } else { self.b.not(bit) };
            cond = Some(match cond {
                Some(c) => self.b.and(c, test),
                None => test,
            });
        }
        match cond {
            Some(c) => c,
            None => self.b.iconst(Ty::I1, 1),
        }
    }

    pub(crate) fn branch_condition(&mut self) -> Inst {
        let (bo, bi) = (self.ins.bo(), self.ins.bi());
        self.branch_cond_inner(bo, bi)
    }

    fn fround_single(&mut self, v: Inst) -> Inst {
        let single = self.b.fconvert(Ty::I32, v);
        self.b.fconvert(Ty::I64, single)
    }

    fn fp_result(&mut self, v: Inst, single: bool) -> R {
        let v = if single { self.fround_single(v) } else { v };
        let d = self.ins.rd();
        self.fs(d, v);
        if self.ins.rc() {
            return Err(Unsupported);
        }
        Ok(())
    }

    pub(crate) fn exec(&mut self) -> R {
        let i = self.ins;
        if i.rc() && matches!(i.opcd(), 59 | 63) {
            return Err(Unsupported);
        }
        let (rd, ra, rb) = (i.rd(), i.ra(), i.rb());
        match i.opcd() {
            4..=6 => self.exec_vmx(),
            2 | 3 => {
                let wide = i.opcd() == 2;
                let a = self.g(ra);
                let b = self.c(i.simm() as u64);
                self.trap_word(i.rd(), a, b, wide)
            }
            7 => {
                let a = self.g(ra);
                let b = self.c(i.simm() as u64);
                let v = self.b.mul(a, b);
                self.s(rd, v);
                Ok(())
            }
            8 => {
                let a = self.g(ra);
                let imm = self.c(i.simm() as u64);
                let v = self.b.sub(imm, a);
                let one = self.b.iconst(Ty::I1, 0);
                let borrow = self.b.sub_borrow(imm, a, one);
                let ca = self.b.not(borrow);
                self.b.set_reg(CA, ca);
                self.s(rd, v);
                Ok(())
            }
            10 | 11 => {
                let wide = i.w & 0x0020_0000 != 0;
                let signed = i.opcd() == 11;
                let a = self.g(ra);
                let imm = if signed { i.simm() as u64 } else { i.uimm() };
                let (a, b) = if wide {
                    (a, self.c(imm))
                } else {
                    let a = self.lo(a);
                    (a, self.k(Ty::I32, imm & 0xffff_ffff))
                };
                self.compare(i.crfd(), a, b, signed);
                Ok(())
            }
            12 | 13 => {
                let a = self.g(ra);
                let imm = self.c(i.simm() as u64);
                let v = self.b.add(a, imm);
                let zero = self.b.iconst(Ty::I1, 0);
                let ca = self.b.add_carry(a, imm, zero);
                self.b.set_reg(CA, ca);
                self.s(rd, v);
                if i.opcd() == 13 {
                    self.record(v);
                }
                Ok(())
            }
            14 | 15 => {
                let base = self.ra0(ra);
                let high = i.uimm() as u32;
                let imm = if i.opcd() == 14 {
                    i.simm() as u64
                } else if ra == 0 && (XENON_ADDRESS_HIGH..0xc000).contains(&high) {
                    (high as u64) << 16
                } else {
                    (i.simm() << 16) as u64
                };
                let imm = self.c(imm);
                let v = self.b.add(base, imm);
                self.s(rd, v);
                Ok(())
            }
            16 if i.lk() && i.is_unconditional_bo() && i.branch_target() == Some(i.va.wrapping_add(4)) => {
                let next = self.c(i.va.wrapping_add(4));
                self.b.set_reg(LR, next);
                Ok(())
            }
            18 if i.lk() && i.branch_target() == Some(i.va.wrapping_add(4)) => {
                let next = self.c(i.va.wrapping_add(4));
                self.b.set_reg(LR, next);
                Ok(())
            }
            17 => Err(Unsupported),
            19 => self.exec_cr(),
            21 if i.mb() <= i.me() => {
                let s = self.g(rd);
                let low = self.lo(s);
                let (sh, mb, me) = (i.sh(), i.mb(), i.me());
                let mask = (mask64(mb + 32, me + 32) & 0xffff_ffff) as u32;
                let v32 = if sh == 0 {
                    if mask == u32::MAX {
                        low
                    } else {
                        let m = self.k(Ty::I32, mask as u64);
                        self.b.and(low, m)
                    }
                } else if mb == 0 && me == 31 - sh {
                    let n = self.k(Ty::I32, sh as u64);
                    self.b.shl(low, n)
                } else if me == 31 && sh == 32 - mb {
                    let n = self.k(Ty::I32, mb as u64);
                    self.b.lshr(low, n)
                } else {
                    let n = self.k(Ty::I32, sh as u64);
                    let rotated = self.b.rol(low, n);
                    if mask == u32::MAX {
                        rotated
                    } else {
                        let m = self.k(Ty::I32, mask as u64);
                        self.b.and(rotated, m)
                    }
                };
                let v = self.zx(v32);
                self.s(ra, v);
                self.rc_record(v);
                Ok(())
            }
            20 | 21 | 23 => {
                let s = self.g(rd);
                let n = if i.opcd() == 23 {
                    let rbv = self.g(rb);
                    let low = self.lo(rbv);
                    let m = self.k(Ty::I32, 31);
                    self.b.and(low, m)
                } else {
                    self.k(Ty::I32, i.sh() as u64)
                };
                let rot = self.rot32(s, n);
                let m = mask64(i.mb() + 32, i.me() + 32);
                let mk = self.c(m);
                let part = self.b.and(rot, mk);
                let v = if i.opcd() == 20 {
                    let old = self.g(ra);
                    let inv = self.c(!m);
                    let kept = self.b.and(old, inv);
                    self.b.or(part, kept)
                } else {
                    part
                };
                self.s(ra, v);
                self.rc_record(v);
                Ok(())
            }
            24..=29 => {
                let s = self.g(rd);
                let imm = if i.opcd() & 1 == 1 { i.uimm() << 16 } else { i.uimm() };
                let imm = self.c(imm);
                let v = match i.opcd() {
                    24 | 25 => self.b.or(s, imm),
                    26 | 27 => self.b.xor(s, imm),
                    _ => self.b.and(s, imm),
                };
                self.s(ra, v);
                if i.opcd() >= 28 {
                    self.record(v);
                }
                Ok(())
            }
            30 => self.exec_rld(),
            31 => self.exec_31(),
            37 if rd == 1 && ra == 1 && i.simm() < 0 => {
                let ea = self.ea_d();
                self.update(ea);
                Ok(())
            }
            32 if rd == 1 && ra == 1 && i.simm() == 0 && self.frame.is_some() => {
                let sp = self.base32(1);
                let v = self.offset32(sp, self.frame.unwrap_or(0) as i64);
                self.b.set_reg(regs::R1, v);
                Ok(())
            }
            32..=45 => {
                let update = i.opcd() & 1 == 1;
                if update && (ra == 0 || (i.opcd() < 36 || (40..44).contains(&i.opcd())) && ra == rd) {
                    return Err(Unsupported);
                }
                let ea = self.ea_d();
                match i.opcd() {
                    32 | 33 => {
                        let v = self.load_int(Ty::I32, ea, false, true);
                        self.s(rd, v);
                    }
                    34 | 35 => {
                        let v = self.load_int(Ty::I8, ea, false, true);
                        self.s(rd, v);
                    }
                    40 | 41 => {
                        let v = self.load_int(Ty::I16, ea, false, true);
                        self.s(rd, v);
                    }
                    42 | 43 => {
                        let v = self.load_int(Ty::I16, ea, true, true);
                        self.s(rd, v);
                    }
                    36 | 37 => {
                        let v = self.g(rd);
                        let v = self.lo(v);
                        self.store_be(ea, v);
                    }
                    38 | 39 => {
                        let v = self.g(rd);
                        let v = self.b.trunc(Ty::I8, v);
                        self.b.store(ea, v);
                    }
                    _ => {
                        let v = self.g(rd);
                        let v = self.b.trunc(Ty::I16, v);
                        self.store_be(ea, v);
                    }
                }
                if update {
                    self.update(ea);
                }
                Ok(())
            }
            46 | 47 => {
                let ea = self.ea_d();
                for (k, r) in (rd..32).enumerate() {
                    let off = self.c(k as u64 * 4);
                    let at = self.b.add(ea, off);
                    if i.opcd() == 46 {
                        let v = self.load_int(Ty::I32, at, false, true);
                        self.s(r, v);
                    } else {
                        let v = self.g(r);
                        let v = self.lo(v);
                        self.store_be(at, v);
                    }
                }
                Ok(())
            }
            48..=55 => {
                let update = i.opcd() & 1 == 1;
                if update && ra == 0 {
                    return Err(Unsupported);
                }
                let ea = self.ea_d();
                self.fp_mem(i.opcd() & !1, rd, ea);
                if update {
                    self.update(ea);
                }
                Ok(())
            }
            58 => {
                if i.w & 3 == 3 || (i.w & 3 == 1 && (ra == 0 || ra == rd)) {
                    return Err(Unsupported);
                }
                let ea = self.ea_ds();
                match i.w & 3 {
                    0 => {
                        let v = self.load_be(Ty::I64, ea);
                        self.s(rd, v);
                    }
                    1 => {
                        if ra == 0 || ra == rd {
                            return Err(Unsupported);
                        }
                        let v = self.load_be(Ty::I64, ea);
                        self.s(rd, v);
                        self.update(ea);
                    }
                    2 => {
                        let v = self.load_int(Ty::I32, ea, true, true);
                        self.s(rd, v);
                    }
                    _ => return Err(Unsupported),
                }
                Ok(())
            }
            62 if rd == 1 && ra == 1 && i.w & 3 == 1 && i.ds() < 0 => {
                let ea = self.ea_ds();
                self.update(ea);
                Ok(())
            }
            62 => {
                if i.w & 2 != 0 {
                    return Err(Unsupported);
                }
                let ea = self.ea_ds();
                match i.w & 3 {
                    0 | 1 => {
                        if i.w & 3 == 1 && ra == 0 {
                            return Err(Unsupported);
                        }
                        let v = self.g(rd);
                        self.store_be(ea, v);
                        if i.w & 3 == 1 {
                            self.update(ea);
                        }
                        Ok(())
                    }
                    _ => Err(Unsupported),
                }
            }
            59 => self.exec_fp(true),
            63 => self.exec_fp(false),
            _ => Err(Unsupported),
        }
    }

    fn fp_mem(&mut self, op: u32, fd: u32, ea: Inst) {
        match op {
            48 => {
                let raw = self.load_be(Ty::I32, ea);
                let v = self.b.fconvert(Ty::I64, raw);
                self.fs(fd, v);
            }
            50 => {
                let v = self.load_be(Ty::I64, ea);
                self.fs(fd, v);
            }
            52 => {
                let v = self.fr(fd);
                let single = self.b.fconvert(Ty::I32, v);
                self.store_be(ea, single);
            }
            _ => {
                let v = self.fr(fd);
                self.store_be(ea, v);
            }
        }
    }

    fn trap_word(&mut self, to: u32, a: Inst, b: Inst, wide: bool) -> R {
        let (a, b) = if wide {
            (a, b)
        } else {
            let a = self.lo(a);
            let b = self.lo(b);
            (a, b)
        };
        let mut cond: Option<Inst> = None;
        for (bit, cc) in [(16, IntCC::Slt), (8, IntCC::Sgt), (4, IntCC::Eq), (2, IntCC::Ult), (1, IntCC::Ugt)]
        {
            if to & bit != 0 {
                let t = self.b.icmp(cc, a, b);
                cond = Some(match cond {
                    Some(c) => self.b.or(c, t),
                    None => t,
                });
            }
        }
        if let Some(c) = cond {
            self.b.trap_if(c, fd_ir::TrapKind::Other);
        }
        Ok(())
    }

    fn exec_cr(&mut self) -> R {
        let i = self.ins;
        let (bt, ba, bb) = (i.rd(), i.ra(), i.rb());
        match i.xo10() {
            0 => {
                let (d, s) = (i.crfd(), i.crfs());
                let v: Vec<Inst> = (0..4).map(|k| self.b.get_reg(regs::crbit(s * 4 + k))).collect();
                for (k, x) in v.into_iter().enumerate() {
                    self.b.set_reg(regs::crbit(d * 4 + k as u32), x);
                }
                Ok(())
            }
            33 | 129 | 193 | 225 | 257 | 289 | 417 | 449 => {
                let a = self.b.get_reg(regs::crbit(ba));
                let b = self.b.get_reg(regs::crbit(bb));
                let v = match i.xo10() {
                    257 => self.b.and(a, b),
                    449 => self.b.or(a, b),
                    193 => self.b.xor(a, b),
                    225 => {
                        let x = self.b.and(a, b);
                        self.b.not(x)
                    }
                    33 => {
                        let x = self.b.or(a, b);
                        self.b.not(x)
                    }
                    289 => {
                        let x = self.b.xor(a, b);
                        self.b.not(x)
                    }
                    129 => {
                        let nb = self.b.not(b);
                        self.b.and(a, nb)
                    }
                    _ => {
                        let nb = self.b.not(b);
                        self.b.or(a, nb)
                    }
                };
                self.b.set_reg(regs::crbit(bt), v);
                Ok(())
            }
            150 => {
                self.intrinsic(crate::intrinsics::ISYNC, &[]);
                Ok(())
            }
            _ => Err(Unsupported),
        }
    }

    fn exec_rld(&mut self) -> R {
        let i = self.ins;
        let (rs, ra) = (i.rd(), i.ra());
        let kind = (i.w >> 2) & 7;
        if kind > 4 || (kind == 4 && (i.w >> 1) & 7 > 1 && (i.w >> 1) & 0xf > 9) {
            return Err(Unsupported);
        }
        let s = self.g(rs);
        let (rot, mask) = if kind == 4 {
            let rbv = self.g(i.rb());
            let m = self.c(63);
            let n = self.b.and(rbv, m);
            let rot = self.b.rol(s, n);
            let mb = i.mb64();
            let mask = if (i.w >> 1) & 1 == 0 { mask64(mb, 63) } else { mask64(0, mb) };
            (rot, mask)
        } else {
            let sh = i.sh64();
            let n = self.c(sh as u64);
            let rot = self.b.rol(s, n);
            let mb = i.mb64();
            let mask = match kind {
                0 => mask64(mb, 63),
                1 => mask64(0, mb),
                2 => mask64(mb, 63 - sh),
                3 => mask64(mb, 63 - sh),
                _ => return Err(Unsupported),
            };
            (rot, mask)
        };
        let mk = self.c(mask);
        let part = self.b.and(rot, mk);
        let v = if kind == 3 {
            let old = self.g(ra);
            let inv = self.c(!mask);
            let kept = self.b.and(old, inv);
            self.b.or(part, kept)
        } else {
            part
        };
        self.s(ra, v);
        self.rc_record(v);
        Ok(())
    }

    fn exec_31(&mut self) -> R {
        let i = self.ins;
        if crate::vmx_decode::decode(i.w).is_some() {
            return self.exec_vmx();
        }
        let (rd, ra, rb) = (i.rd(), i.ra(), i.rb());
        let xo9 = i.xo9();
        if matches!(
            xo9,
            8 | 10
                | 40
                | 104
                | 136
                | 138
                | 200
                | 202
                | 232
                | 234
                | 266
                | 233
                | 235
                | 457
                | 459
                | 489
                | 491
                | 9
                | 11
                | 73
                | 75
        ) {
            if i.oe() {
                return Err(Unsupported);
            }
            return self.exec_xo(xo9);
        }
        match i.xo10() {
            0 | 32 => {
                let wide = i.w & 0x0020_0000 != 0;
                let (a, b) = (self.g(ra), self.g(rb));
                let (a, b) = if wide {
                    (a, b)
                } else {
                    let a = self.lo(a);
                    let b = self.lo(b);
                    (a, b)
                };
                self.compare(i.crfd(), a, b, i.xo10() == 0);
                Ok(())
            }
            4 | 68 => {
                let (a, b) = (self.g(ra), self.g(rb));
                self.trap_word(rd, a, b, i.xo10() == 68)
            }
            19 => {
                let mut v = self.k(Ty::I32, 0);
                for bit in 0..32 {
                    let b = self.b.get_reg(regs::crbit(bit));
                    let w = self.b.zext(Ty::I32, b);
                    let sh = self.k(Ty::I32, 31 - bit as u64);
                    let w = self.b.shl(w, sh);
                    v = self.b.or(v, w);
                }
                let v = self.zx(v);
                self.s(rd, v);
                Ok(())
            }
            144 => {
                let crm = (i.w >> 12) & 0xff;
                let s = self.g(rd);
                for field in 0..8 {
                    if crm & (0x80 >> field) == 0 {
                        continue;
                    }
                    for k in 0..4 {
                        let bit = field * 4 + k;
                        let sh = self.c(31 - bit as u64);
                        let x = self.b.lshr(s, sh);
                        let x = self.b.trunc(Ty::I1, x);
                        self.b.set_reg(regs::crbit(bit), x);
                    }
                }
                Ok(())
            }
            24 | 536 | 27 | 539 => {
                let wide = matches!(i.xo10(), 27 | 539);
                let s = self.g(rd);
                let n = self.g(rb);
                let bits = if wide { 127 } else { 63 };
                let m = self.c(bits);
                let n = self.b.and(n, m);
                let width = if wide { 64 } else { 32 };
                let limit = self.c(width);
                let big = self.b.icmp(IntCC::Uge, n, limit);
                let v = if wide {
                    let m63 = self.c(63);
                    let nn = self.b.and(n, m63);
                    if i.xo10() == 27 { self.b.shl(s, nn) } else { self.b.lshr(s, nn) }
                } else {
                    let low = self.lo(s);
                    let nn = self.b.trunc(Ty::I32, n);
                    let m31 = self.k(Ty::I32, 31);
                    let nn = self.b.and(nn, m31);
                    let r = if i.xo10() == 24 { self.b.shl(low, nn) } else { self.b.lshr(low, nn) };
                    self.zx(r)
                };
                let zero = self.c(0);
                let v = self.b.select(big, zero, v);
                self.s(ra, v);
                self.rc_record(v);
                Ok(())
            }
            792 | 824 => {
                let s = self.g(rd);
                let low = self.lo(s);
                let n = if i.xo10() == 824 {
                    self.k(Ty::I32, i.sh() as u64)
                } else {
                    let n = self.g(rb);
                    let n = self.lo(n);
                    let m = self.k(Ty::I32, 63);
                    self.b.and(n, m)
                };
                let c31 = self.k(Ty::I32, 31);
                let nn = self.b.umin(n, c31);
                let r = self.b.ashr(low, nn);
                let v = self.sx(r);
                let zero32 = self.k(Ty::I32, 0);
                let neg = self.b.icmp(IntCC::Slt, low, zero32);
                let ones = self.k(Ty::I32, u32::MAX as u64);
                let wide_n = self.b.zext(Ty::I64, n);
                let one64 = self.c(1);
                let shifted = self.b.shl(one64, wide_n);
                let lowmask64 = self.b.sub(shifted, one64);
                let lowmask = self.b.trunc(Ty::I32, lowmask64);
                let c32 = self.k(Ty::I32, 32);
                let all = self.b.icmp(IntCC::Uge, n, c32);
                let lowmask = self.b.select(all, ones, lowmask);
                let lost = self.b.and(low, lowmask);
                let z = self.k(Ty::I32, 0);
                let any = self.b.icmp(IntCC::Ne, lost, z);
                let ca = self.b.and(neg, any);
                self.b.set_reg(CA, ca);
                self.s(ra, v);
                self.rc_record(v);
                Ok(())
            }
            794 | 826 | 827 => {
                let s = self.g(rd);
                let n = if i.xo10() == 794 {
                    let n = self.g(rb);
                    let m = self.c(127);
                    self.b.and(n, m)
                } else {
                    self.c(i.sh64() as u64)
                };
                let c63 = self.c(63);
                let nn = self.b.umin(n, c63);
                let v = self.b.ashr(s, nn);
                let zero = self.c(0);
                let neg = self.b.icmp(IntCC::Slt, s, zero);
                let one = self.c(1);
                let shifted = self.b.shl(one, nn);
                let lowmask = self.b.sub(shifted, one);
                let c64 = self.c(64);
                let all = self.b.icmp(IntCC::Uge, n, c64);
                let ones = self.c(u64::MAX);
                let lowmask = self.b.select(all, ones, lowmask);
                let lost = self.b.and(s, lowmask);
                let any = self.b.icmp(IntCC::Ne, lost, zero);
                let ca = self.b.and(neg, any);
                self.b.set_reg(CA, ca);
                self.s(ra, v);
                self.rc_record(v);
                Ok(())
            }
            26 | 58 => {
                let s = self.g(rd);
                let v = if i.xo10() == 26 {
                    let low = self.lo(s);
                    let z = self.b.clz(low);
                    self.zx(z)
                } else {
                    self.b.clz(s)
                };
                self.s(ra, v);
                self.rc_record(v);
                Ok(())
            }
            28 | 60 | 124 | 284 | 316 | 412 | 444 | 476 => {
                let (s, b) = (self.g(rd), self.g(rb));
                let v = match i.xo10() {
                    28 => self.b.and(s, b),
                    60 => {
                        let nb = self.b.not(b);
                        self.b.and(s, nb)
                    }
                    124 => {
                        let x = self.b.or(s, b);
                        self.b.not(x)
                    }
                    284 => {
                        let x = self.b.xor(s, b);
                        self.b.not(x)
                    }
                    316 => self.b.xor(s, b),
                    412 => {
                        let nb = self.b.not(b);
                        self.b.or(s, nb)
                    }
                    444 => self.b.or(s, b),
                    _ => {
                        let x = self.b.and(s, b);
                        self.b.not(x)
                    }
                };
                self.s(ra, v);
                self.rc_record(v);
                Ok(())
            }
            922 | 954 | 986 => {
                let s = self.g(rd);
                let ty = match i.xo10() {
                    922 => Ty::I16,
                    954 => Ty::I8,
                    _ => Ty::I32,
                };
                let t = self.b.trunc(ty, s);
                let v = self.sx(t);
                self.s(ra, v);
                self.rc_record(v);
                Ok(())
            }
            339 | 467 => {
                let reg = match i.spr() {
                    8 => LR,
                    9 => CTR,
                    _ => return Err(Unsupported),
                };
                if i.xo10() == 339 {
                    let v = self.b.get_reg(reg);
                    self.s(rd, v);
                } else {
                    let v = self.g(rd);
                    self.b.set_reg(reg, v);
                }
                Ok(())
            }
            23 | 87 | 279 | 343 | 21 | 341 | 55 | 119 | 311 | 375 | 53 | 373 => {
                let (ty, signed) = match i.xo10() {
                    23 | 55 => (Ty::I32, false),
                    87 | 119 => (Ty::I8, false),
                    279 | 311 => (Ty::I16, false),
                    343 | 375 => (Ty::I16, true),
                    21 | 53 => (Ty::I64, false),
                    _ => (Ty::I32, true),
                };
                let update = matches!(i.xo10(), 55 | 119 | 311 | 375 | 53 | 373);
                if update && (ra == 0 || ra == rd) {
                    return Err(Unsupported);
                }
                let ea = self.ea_x();
                let v = self.load_int(ty, ea, signed, true);
                self.s(rd, v);
                if update {
                    self.update(ea);
                }
                Ok(())
            }
            151 | 215 | 407 | 149 | 183 | 247 | 439 | 181 => {
                let ty = match i.xo10() {
                    151 | 183 => Ty::I32,
                    215 | 247 => Ty::I8,
                    407 | 439 => Ty::I16,
                    _ => Ty::I64,
                };
                let update = matches!(i.xo10(), 183 | 247 | 439 | 181);
                if update && ra == 0 {
                    return Err(Unsupported);
                }
                let ea = self.ea_x();
                let v = self.g(rd);
                let v = if ty == Ty::I64 { v } else { self.b.trunc(ty, v) };
                self.store_be(ea, v);
                if update {
                    self.update(ea);
                }
                Ok(())
            }
            534 | 790 | 532 => {
                let ty = match i.xo10() {
                    534 => Ty::I32,
                    790 => Ty::I16,
                    _ => Ty::I64,
                };
                let ea = self.ea_x();
                let v = self.load_int(ty, ea, false, false);
                self.s(rd, v);
                Ok(())
            }
            662 | 918 | 660 => {
                let ty = match i.xo10() {
                    662 => Ty::I32,
                    918 => Ty::I16,
                    _ => Ty::I64,
                };
                let ea = self.ea_x();
                let v = self.g(rd);
                let v = if ty == Ty::I64 { v } else { self.b.trunc(ty, v) };
                self.store_reversed(ea, v);
                Ok(())
            }
            535 | 567 | 599 | 631 | 663 | 695 | 727 | 759 => {
                let update = matches!(i.xo10(), 567 | 631 | 695 | 759);
                if update && ra == 0 {
                    return Err(Unsupported);
                }
                let op = match i.xo10() {
                    535 | 567 => 48,
                    599 | 631 => 50,
                    663 | 695 => 52,
                    _ => 54,
                };
                let ea = self.ea_x();
                self.fp_mem(op, rd, ea);
                if update {
                    self.update(ea);
                }
                Ok(())
            }
            983 => {
                let ea = self.ea_x();
                let v = self.fr(rd);
                let v = self.lo(v);
                self.store_be(ea, v);
                Ok(())
            }
            54 | 86 | 246 | 278 | 982 => Ok(()),
            371 => {
                let call = self.intrinsic(crate::intrinsics::MFTB, &[]);
                let v = self.b.result(call, 0);
                self.s(rd, v);
                Ok(())
            }
            598 => {
                self.intrinsic(crate::intrinsics::SYNC, &[]);
                Ok(())
            }
            854 => {
                self.intrinsic(crate::intrinsics::EIEIO, &[]);
                Ok(())
            }
            20 | 84 => {
                let ea = self.ea_x();
                let v = if i.xo10() == 20 {
                    self.load_int(Ty::I32, ea, false, true)
                } else {
                    self.load_be(Ty::I64, ea)
                };
                self.s(rd, v);
                Ok(())
            }
            150 | 214 if i.rc() => {
                let ea = self.ea_x();
                let v = self.g(rd);
                let v = if i.xo10() == 150 { self.lo(v) } else { v };
                self.store_be(ea, v);
                let no = self.b.iconst(Ty::I1, 0);
                let yes = self.b.iconst(Ty::I1, 1);
                let so = self.so();
                self.set_cr(0, no, no, yes, so);
                Ok(())
            }
            1014 => {
                let ea = self.ea_x();
                let line = if rd == 1 { 128 } else { 32 };
                let mask = self.k(Ty::I32, u64::from(!(line - 1u32)));
                let at = self.b.and(ea, mask);
                let zero = self.b.const_value(&fd_ir::Value::zero(Ty::I128));
                for k in 0..line / 16 {
                    let p = self.offset32(at, i64::from(k * 16));
                    self.b.store(p, zero);
                }
                Ok(())
            }
            83 => {
                let v = self.b.get_reg(MSR);
                self.s(rd, v);
                Ok(())
            }
            146 | 178 => {
                let v = self.g(rd);
                let v = if i.w & 0x0001_0000 != 0 {
                    let old = self.b.get_reg(MSR);
                    let keep = self.c(!0x8002);
                    let take = self.c(0x8002);
                    let kept = self.b.and(old, keep);
                    let taken = self.b.and(v, take);
                    self.b.or(kept, taken)
                } else {
                    v
                };
                self.b.set_reg(MSR, v);
                Ok(())
            }
            _ => Err(Unsupported),
        }
    }

    fn exec_xo(&mut self, xo: u32) -> R {
        let i = self.ins;
        let (rd, ra, rb) = (i.rd(), i.ra(), i.rb());
        let a = self.g(ra);
        let b = self.g(rb);
        let f0 = self.b.iconst(Ty::I1, 0);
        let v = match xo {
            266 => self.b.add(a, b),
            40 => self.b.sub(b, a),
            104 => self.b.neg(a),
            10 => {
                let ca = self.b.add_carry(a, b, f0);
                self.b.set_reg(CA, ca);
                self.b.add(a, b)
            }
            8 => {
                let borrow = self.b.sub_borrow(b, a, f0);
                let ca = self.b.not(borrow);
                self.b.set_reg(CA, ca);
                self.b.sub(b, a)
            }
            138 | 202 | 234 => {
                let cin = self.b.get_reg(CA);
                let rhs = match xo {
                    138 => b,
                    202 => self.c(0),
                    _ => self.c(u64::MAX),
                };
                let ca = self.b.add_carry(a, rhs, cin);
                let sum = self.b.add(a, rhs);
                let cw = self.zx(cin);
                let v = self.b.add(sum, cw);
                self.b.set_reg(CA, ca);
                v
            }
            136 | 200 | 232 => {
                let cin = self.b.get_reg(CA);
                let na = self.b.not(a);
                let rhs = match xo {
                    136 => b,
                    200 => self.c(0),
                    _ => self.c(u64::MAX),
                };
                let ca = self.b.add_carry(na, rhs, cin);
                let sum = self.b.add(na, rhs);
                let cw = self.zx(cin);
                let v = self.b.add(sum, cw);
                self.b.set_reg(CA, ca);
                v
            }
            233 => self.b.mul(a, b),
            235 => {
                let la = self.lo(a);
                let lb = self.lo(b);
                let sa = self.sx(la);
                let sb = self.sx(lb);
                self.b.mul(sa, sb)
            }
            73 => self.b.mulhis(a, b),
            9 => self.b.mulhiu(a, b),
            75 | 11 => {
                let la = self.lo(a);
                let lb = self.lo(b);
                let h = if xo == 75 { self.b.mulhis(la, lb) } else { self.b.mulhiu(la, lb) };
                let hi = self.b.undef(Ty::I32, UndefReason::Value);
                self.b.concat(hi, h)
            }
            457 | 489 => {
                let zero = self.c(0);
                let isz = self.b.icmp(IntCC::Eq, b, zero);
                let one = self.c(1);
                let safe_b = self.b.select(isz, one, b);
                let q = if xo == 457 {
                    self.b.udiv(a, safe_b)
                } else {
                    let min = self.c(1u64 << 63);
                    let ovf_a = self.b.icmp(IntCC::Eq, a, min);
                    let m1 = self.c(u64::MAX);
                    let ovf_b = self.b.icmp(IntCC::Eq, safe_b, m1);
                    let ovf = self.b.and(ovf_a, ovf_b);
                    let safe_b = self.b.select(ovf, one, safe_b);
                    self.b.sdiv(a, safe_b)
                };
                let u = self.b.undef(Ty::I64, UndefReason::Value);
                self.b.select(isz, u, q)
            }
            459 | 491 => {
                let la = self.lo(a);
                let lb = self.lo(b);
                let zero = self.k(Ty::I32, 0);
                let isz = self.b.icmp(IntCC::Eq, lb, zero);
                let one = self.k(Ty::I32, 1);
                let safe_b = self.b.select(isz, one, lb);
                let (q, bad) = if xo == 459 {
                    (self.b.udiv(la, safe_b), isz)
                } else {
                    let min = self.k(Ty::I32, 0x8000_0000);
                    let ovf_a = self.b.icmp(IntCC::Eq, la, min);
                    let m1 = self.k(Ty::I32, 0xffff_ffff);
                    let ovf_b = self.b.icmp(IntCC::Eq, safe_b, m1);
                    let ovf = self.b.and(ovf_a, ovf_b);
                    let safe_b = self.b.select(ovf, one, safe_b);
                    let bad = self.b.or(isz, ovf);
                    (self.b.sdiv(la, safe_b), bad)
                };
                let u = self.b.undef(Ty::I32, UndefReason::Value);
                let q = self.b.select(bad, u, q);
                let hi = self.b.undef(Ty::I32, UndefReason::Value);
                self.b.concat(hi, q)
            }
            _ => return Err(Unsupported),
        };
        self.s(rd, v);
        if i.rc() {
            self.record(v);
        }
        Ok(())
    }

    fn set_fpscr_bits(&mut self, mask: u32, value: Inst) {
        let old = self.b.get_reg(FPSCR);
        let keep = self.k(Ty::I32, u64::from(!mask));
        let kept = self.b.and(old, keep);
        let take = self.k(Ty::I32, u64::from(mask));
        let taken = self.b.and(value, take);
        let new = self.b.or(kept, taken);
        self.b.set_reg(FPSCR, new);
        self.fpscr_record();
    }

    fn fpscr_record(&mut self) {
        if !self.ins.rc() {
            return;
        }
        let f = self.b.get_reg(FPSCR);
        for k in 0..4u32 {
            let sh = self.k(Ty::I32, u64::from(31 - k));
            let x = self.b.lshr(f, sh);
            let x = self.b.trunc(Ty::I1, x);
            self.b.set_reg(regs::crbit(4 + k), x);
        }
    }

    fn exec_fp(&mut self, single: bool) -> R {
        let i = self.ins;
        let (fd, fa, fb, fc) = (i.rd(), i.ra(), i.rb(), i.rc_reg());
        match i.xo5() {
            18 | 20 | 21 | 25 => {
                let a = self.fr(fa);
                let other = if i.xo5() == 25 { self.fr(fc) } else { self.fr(fb) };
                let v = match i.xo5() {
                    18 => self.b.fdiv(a, other),
                    20 => self.b.fsub(a, other),
                    21 => self.b.fadd(a, other),
                    _ => self.b.fmul(a, other),
                };
                return self.fp_result(v, single);
            }
            22 => {
                let b = self.fr(fb);
                let v = self.b.fsqrt(b);
                return self.fp_result(v, single);
            }
            24 if single => {
                let b = self.fr(fb);
                let one = self.c(1.0f64.to_bits());
                let v = self.b.fdiv(one, b);
                return self.fp_result(v, single);
            }
            26 if !single => {
                let b = self.fr(fb);
                let root = self.b.fsqrt(b);
                let one = self.c(1.0f64.to_bits());
                let v = self.b.fdiv(one, root);
                return self.fp_result(v, single);
            }
            28..=31 => {
                let a = self.fr(fa);
                let c = self.fr(fc);
                let b = self.fr(fb);
                let addend = if matches!(i.xo5(), 28 | 30) { self.b.fneg(b) } else { b };
                let r = self.b.fmul_add(a, c, addend);
                let v = if i.xo5() >= 30 { self.b.fneg(r) } else { r };
                return self.fp_result(v, single);
            }
            23 if !single => {
                let a = self.fr(fa);
                let zero = self.c(0);
                let ge = self.b.fcmp(FloatCC::Oge, a, zero);
                let c = self.fr(fc);
                let b = self.fr(fb);
                let v = self.b.select(ge, c, b);
                return self.fp_result(v, false);
            }
            _ => {}
        }
        if single {
            return Err(Unsupported);
        }
        match i.xo10() {
            0 | 32 => {
                let a = self.fr(fa);
                let b = self.fr(fb);
                let lt = self.b.fcmp(FloatCC::Olt, a, b);
                let gt = self.b.fcmp(FloatCC::Ogt, a, b);
                let eq = self.b.fcmp(FloatCC::Oeq, a, b);
                let un = self.b.fcmp(FloatCC::Uno, a, b);
                self.set_cr(i.crfd(), lt, gt, eq, un);
                Ok(())
            }
            12 => {
                let b = self.fr(fb);
                let v = self.fround_single(b);
                self.fs(fd, v);
                Ok(())
            }
            14 | 15 | 814 | 815 => {
                let wide = i.xo10() >= 814;
                let round = if i.xo10() & 1 == 0 { RoundMode::NearestEven } else { RoundMode::TowardZero };
                let b = self.fr(fb);
                let ty = if wide { Ty::I64 } else { Ty::I32 };
                let mode = FToIMode { round, saturate: true };
                let conv = self.b.ftosi(mode, ty, b);
                let nan = self.b.fcmp(FloatCC::Uno, b, b);
                let min = self.k(ty, if wide { 1u64 << 63 } else { 0x8000_0000 });
                let r = self.b.select(nan, min, conv);
                let v = if wide {
                    r
                } else {
                    let hi = self.b.undef(Ty::I32, UndefReason::Value);
                    self.b.concat(hi, r)
                };
                self.fs(fd, v);
                Ok(())
            }
            846 => {
                let b = self.fr(fb);
                let v = self.b.sitof(Ty::I64, b);
                self.fs(fd, v);
                Ok(())
            }
            40 | 72 | 136 | 264 => {
                let b = self.fr(fb);
                let v = match i.xo10() {
                    40 => self.b.fneg(b),
                    72 => b,
                    136 => {
                        let x = self.b.fabs(b);
                        self.b.fneg(x)
                    }
                    _ => self.b.fabs(b),
                };
                self.fs(fd, v);
                Ok(())
            }
            583 => {
                let f = self.b.get_reg(FPSCR);
                let w = self.zx(f);
                self.fs(fd, w);
                self.fpscr_record();
                Ok(())
            }
            711 => {
                let fields = (i.w >> 17) & 0xff;
                let mask = (0..8)
                    .filter(|f| fields & (0x80 >> f) != 0)
                    .fold(0u32, |m, f| m | 0xf000_0000 >> (f * 4));
                let b = self.fr(fb);
                let b = self.lo(b);
                self.set_fpscr_bits(mask, b);
                Ok(())
            }
            134 => {
                let shift = (7 - (fd >> 2)) * 4;
                let value = self.k(Ty::I32, u64::from(((i.w >> 12) & 0xf) << shift));
                self.set_fpscr_bits(0xf << shift, value);
                Ok(())
            }
            38 | 70 => {
                let mask = 0x8000_0000u32 >> fd;
                let value = self.k(Ty::I32, if i.xo10() == 38 { u64::from(mask) } else { 0 });
                self.set_fpscr_bits(mask, value);
                Ok(())
            }
            _ => Err(Unsupported),
        }
    }
}
