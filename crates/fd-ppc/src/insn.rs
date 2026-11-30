#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Insn {
    pub w: u32,
    pub va: u64,
}

#[inline]
pub fn sext(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value as i64) << shift) >> shift
}

impl Insn {
    #[inline]
    pub fn new(w: u32, va: u64) -> Insn {
        Insn { w, va }
    }
    #[inline]
    pub fn opcd(self) -> u32 {
        self.w >> 26
    }
    #[inline]
    pub fn rd(self) -> u32 {
        (self.w >> 21) & 31
    }
    #[inline]
    pub fn ra(self) -> u32 {
        (self.w >> 16) & 31
    }
    #[inline]
    pub fn rb(self) -> u32 {
        (self.w >> 11) & 31
    }
    #[inline]
    pub fn rc_reg(self) -> u32 {
        (self.w >> 6) & 31
    }
    #[inline]
    pub fn simm(self) -> i64 {
        sext(self.w & 0xffff, 16)
    }
    #[inline]
    pub fn uimm(self) -> u64 {
        (self.w & 0xffff) as u64
    }
    #[inline]
    pub fn ds(self) -> i64 {
        sext(self.w & 0xfffc, 16)
    }
    #[inline]
    pub fn xo10(self) -> u32 {
        (self.w >> 1) & 0x3ff
    }
    #[inline]
    pub fn xo9(self) -> u32 {
        (self.w >> 1) & 0x1ff
    }
    #[inline]
    pub fn xo5(self) -> u32 {
        (self.w >> 1) & 0x1f
    }
    #[inline]
    pub fn rc(self) -> bool {
        self.w & 1 != 0
    }
    #[inline]
    pub fn oe(self) -> bool {
        self.w & 0x400 != 0
    }
    #[inline]
    pub fn lk(self) -> bool {
        self.w & 1 != 0
    }
    #[inline]
    pub fn aa(self) -> bool {
        self.w & 2 != 0
    }
    #[inline]
    pub fn bo(self) -> u32 {
        (self.w >> 21) & 31
    }
    #[inline]
    pub fn bi(self) -> u32 {
        (self.w >> 16) & 31
    }
    #[inline]
    pub fn crfd(self) -> u32 {
        (self.w >> 23) & 7
    }
    #[inline]
    pub fn crfs(self) -> u32 {
        (self.w >> 18) & 7
    }
    #[inline]
    pub fn sh(self) -> u32 {
        (self.w >> 11) & 31
    }
    #[inline]
    pub fn mb(self) -> u32 {
        (self.w >> 6) & 31
    }
    #[inline]
    pub fn me(self) -> u32 {
        (self.w >> 1) & 31
    }
    #[inline]
    pub fn sh64(self) -> u32 {
        ((self.w >> 11) & 31) | (((self.w >> 1) & 1) << 5)
    }
    #[inline]
    pub fn mb64(self) -> u32 {
        let raw = (self.w >> 5) & 63;
        ((raw & 1) << 5) | (raw >> 1)
    }
    #[inline]
    pub fn spr(self) -> u32 {
        let raw = (self.w >> 11) & 0x3ff;
        ((raw & 31) << 5) | (raw >> 5)
    }

    pub fn branch_target(self) -> Option<u64> {
        match self.opcd() {
            18 => {
                let li = sext(self.w & 0x03ff_fffc, 26);
                Some(if self.aa() { li as u64 } else { self.va.wrapping_add(li as u64) } & 0xffff_ffff)
            }
            16 => {
                let bd = sext(self.w & 0xfffc, 16);
                Some(if self.aa() { bd as u64 } else { self.va.wrapping_add(bd as u64) } & 0xffff_ffff)
            }
            _ => None,
        }
    }

    pub fn is_unconditional_bo(self) -> bool {
        self.bo() & 0x14 == 0x14
    }

    pub fn flow(self) -> PFlow {
        let w = self.w;
        match self.opcd() {
            0 | 1 | 9 | 22 | 56 | 57 | 60 | 61 => PFlow::Invalid,
            2 | 3 => {
                if self.rd() == 31 {
                    PFlow::Trap
                } else {
                    PFlow::Next
                }
            }
            16 => {
                let target = self.branch_target().unwrap_or(0);
                let next = self.va.wrapping_add(4);
                match (self.lk(), self.is_unconditional_bo()) {
                    (true, true) if target == next => PFlow::Next,
                    (true, true) => PFlow::Call(target),
                    (true, false) => PFlow::Stop,
                    (false, true) => PFlow::Jump(target),
                    (false, false) => PFlow::CondJump(target),
                }
            }
            17 => PFlow::Next,
            18 => {
                let target = self.branch_target().unwrap_or(0);
                if self.lk() {
                    if target == self.va.wrapping_add(4) { PFlow::Next } else { PFlow::Call(target) }
                } else {
                    PFlow::Jump(target)
                }
            }
            19 => match self.xo10() {
                16 => match (self.lk(), self.is_unconditional_bo()) {
                    (false, true) => PFlow::Return,
                    (false, false) => PFlow::CondReturn,
                    (true, true) => PFlow::CallIndirect,
                    (true, false) => PFlow::Stop,
                },
                528 => match (self.lk(), self.bo() & 0x10 != 0) {
                    (false, true) => PFlow::JumpIndirect,
                    (true, true) => PFlow::CallIndirect,
                    _ => PFlow::Stop,
                },
                50 | 18 | 82 | 274 => PFlow::Stop,
                0 | 33 | 129 | 150 | 193 | 225 | 257 | 289 | 417 | 449 => PFlow::Next,
                _ => PFlow::Invalid,
            },
            31 => match self.xo10() {
                4 if self.rd() == 31 => PFlow::Trap,
                68 if self.rd() == 31 => PFlow::Trap,
                _ => PFlow::Next,
            },
            _ => {
                if w == 0 {
                    PFlow::Invalid
                } else {
                    PFlow::Next
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PFlow {
    Next,
    Call(u64),
    CallIndirect,
    Jump(u64),
    JumpIndirect,
    CondJump(u64),
    Return,
    CondReturn,
    Trap,
    Stop,
    Invalid,
}

#[inline]
pub fn word(bytes: &[u8], off: usize) -> Option<u32> {
    let b = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HelperEnd {
    Return,
    RestoreLinkAndReturn,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Helper {
    pub len: u32,
    pub end: HelperEnd,
}

pub const MAX_HELPER_INSNS: usize = 96;

fn is_helper_body(i: Insn) -> bool {
    let (op, ra) = (i.opcd(), i.ra());
    match op {
        58 | 62 => ra == 1 && i.w & 3 == 0,
        32 | 36 => ra == 1 || ra == 12,
        50 | 54 => ra == 1 || ra == 12,
        _ => false,
    }
}

pub fn helper_at(bytes: &[u8], off: usize, va: u64) -> Option<Helper> {
    let first = Insn::new(word(bytes, off)?, va);
    if !is_helper_body(first) {
        return None;
    }
    let mut saw_body = false;
    for k in 0..MAX_HELPER_INSNS {
        let i = Insn::new(word(bytes, off + k * 4)?, va + k as u64 * 4);
        if i.w == 0x4e80_0020 {
            if !saw_body {
                return None;
            }
            let prev = (k >= 1).then(|| word(bytes, off + (k - 1) * 4)).flatten();
            let end =
                if prev == Some(0x7d88_03a6) { HelperEnd::RestoreLinkAndReturn } else { HelperEnd::Return };
            return Some(Helper { len: (k as u32 + 1) * 4, end });
        }
        if i.w == 0x7d88_03a6 {
            continue;
        }
        if !is_helper_body(i) {
            return None;
        }
        if matches!(i.opcd(), 58 | 62 | 50 | 54) {
            saw_body = true;
        }
        if matches!(i.opcd(), 32 | 36) && i.ra() == 1 && i.rd() != 12 {
            return None;
        }
    }
    None
}
