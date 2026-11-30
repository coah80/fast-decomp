use fd_core::{EntryEncoding, Va};
use fd_image::{FuncHint, Image};
use fd_ppc::insn::{self, Insn, PFlow};

use crate::isa::{
    ChainBlock, ChainExit, Cursor, Flow, Isa, JumpProof, RegEffect, RegFact, StackOp, Step, TableProof,
    TargetCheck, Trap,
};
use crate::program::Thunk;

pub(crate) struct Ppc;

#[derive(Clone, Copy, Default)]
struct Known {
    value: u64,
    at: u64,
    slot: bool,
}

pub(crate) struct PpcCursor<'a> {
    bytes: &'a [u8],
    va: u64,
    pos: usize,
    ins: Insn,
    regs: [Option<Known>; 32],
    ctr: Option<Known>,
    after_call: bool,
    address: Option<u64>,
    stack: Option<StackOp>,
    slot: Option<u64>,
}

const FRAME: u32 = 31;

fn gpr_writes(i: Insn) -> [Option<u32>; 2] {
    let (rd, ra) = (Some(i.rd()), Some(i.ra()));
    let update = |u: bool| if u { ra } else { None };
    match i.opcd() {
        7 | 8 | 12 | 13 | 14 | 15 => [rd, None],
        20 | 21 | 23 | 24..=30 => [ra, None],
        32 | 34 | 40 | 42 | 46 => [rd, None],
        33 | 35 | 41 | 43 => [rd, ra],
        37 | 39 | 45 | 49 | 51 | 53 | 55 => [ra, None],
        58 => [rd, update(i.w & 3 == 1)],
        62 => [update(i.w & 3 == 1), None],
        31 => {
            let xo = i.xo10();
            let xo9 = i.xo9();
            if matches!(
                xo9,
                8 | 9
                    | 10
                    | 11
                    | 40
                    | 73
                    | 75
                    | 104
                    | 136
                    | 138
                    | 200
                    | 202
                    | 232
                    | 233
                    | 234
                    | 235
                    | 266
                    | 457
                    | 459
                    | 489
                    | 491
            ) {
                return [rd, None];
            }
            match xo {
                0 | 32 | 4 | 68 | 144 | 467 | 54 | 86 | 246 | 278 | 982 | 1014 | 151 | 215 | 407 | 149
                | 662 | 918 | 660 | 663 | 727 | 983 | 150 | 214 | 231 | 135 | 167 | 199 | 487 | 647 | 679
                | 598 | 854 => [None, None],
                183 | 247 | 439 | 181 | 695 | 759 => [ra, None],
                23 | 87 | 279 | 343 | 21 | 341 | 534 | 790 | 532 | 20 | 84 | 19 | 339 | 371 | 83 => {
                    [rd, None]
                }
                55 | 119 | 311 | 375 | 53 | 373 => [rd, ra],
                567 | 631 => [ra, None],
                535 | 599 => [None, None],
                24 | 26 | 27 | 28 | 58 | 60 | 124 | 284 | 316 | 412 | 444 | 476 | 536 | 539 | 792 | 794
                | 824 | 826 | 827 | 922 | 954 | 986 => [ra, None],
                _ => [rd, ra],
            }
        }
        4..=6 => [None, None],
        48 | 50 | 52 | 54 | 36 | 38 | 44 | 47 | 59 | 63 | 2 | 3 | 10 | 11 | 16 | 18 | 19 | 17 => [None, None],
        _ => [rd, ra],
    }
}

fn helper_in(bytes: &[u8], base: u64, target: u64) -> bool {
    target
        .checked_sub(base)
        .and_then(|off| usize::try_from(off).ok())
        .and_then(|off| insn::helper_at(bytes, off, target))
        .is_some()
}

impl PpcCursor<'_> {
    fn reset(&mut self) {
        self.regs = [None; 32];
        self.ctr = None;
        self.after_call = false;
    }

    fn track(&mut self) {
        let i = self.ins;
        self.address = None;
        self.stack = None;
        self.slot = None;
        let (rd, ra) = (i.rd() as usize, i.ra() as usize);
        let at = i.va;
        let base =
            |c: &Self, r: usize| if r == 0 { Some(Known { value: 0, at, slot: false }) } else { c.regs[r] };
        let mut set: [(Option<u32>, Option<Known>); 2] = [(None, None), (None, None)];
        match i.opcd() {
            14 | 15 => {
                let imm = if i.opcd() == 14 { i.simm() } else { i.simm() << 16 };
                let v = base(self, ra).filter(|k| !k.slot).map(|k| Known {
                    value: k.value.wrapping_add(imm as u64) & 0xffff_ffff,
                    at,
                    slot: false,
                });
                if i.opcd() == 14 && ra != 0 && v.is_some() {
                    self.address = v.map(|k| k.value);
                }
                set[0] = (Some(rd as u32), v);
                if rd == 1 && ra == 1 && i.opcd() == 14 {
                    self.stack = Some(StackOp::Grow(-(i.simm() as i32)));
                } else if rd == 1 && ra == FRAME as usize && i.opcd() == 14 {
                    self.stack = Some(StackOp::FromFrame(i.simm() as i32));
                } else if rd == FRAME as usize && ra == 1 && i.opcd() == 14 {
                    self.stack = Some(StackOp::SetFrame(i.simm() as i32));
                } else if rd == 1 {
                    self.stack = Some(StackOp::Lost);
                } else if rd == FRAME as usize {
                    self.stack = Some(StackOp::ClobberFrame);
                }
            }
            24 if i.uimm() == 0 => {
                set[0] = (Some(ra as u32), self.regs[rd]);
            }
            24 => {
                let v = self.regs[rd].filter(|k| !k.slot).map(|k| Known {
                    value: k.value | i.uimm(),
                    at,
                    slot: false,
                });
                self.address = v.map(|k| k.value);
                set[0] = (Some(ra as u32), v);
            }
            32 if ra != 0 => {
                let slot = self.regs[ra]
                    .filter(|k| !k.slot)
                    .map(|k| k.value.wrapping_add(i.simm() as u64) & 0xffff_ffff);
                set[0] = (Some(rd as u32), slot.map(|s| Known { value: s, at, slot: true }));
                if rd == 1 {
                    self.stack = Some(StackOp::Lost);
                }
            }
            37 | 62 if i.rd() == 1 && i.ra() == 1 && (i.opcd() == 37 || i.w & 3 == 1) => {
                let d = if i.opcd() == 37 { i.simm() } else { i.ds() };
                self.stack = Some(StackOp::Grow(-(d as i32)));
            }
            31 if i.xo10() == 444 && i.rd() == i.rb() => {
                let v = self.regs[rd];
                set[0] = (Some(ra as u32), v);
                if ra == 1 && rd == FRAME as usize {
                    self.stack = Some(StackOp::FromFrame(0));
                } else if ra == FRAME as usize && rd == 1 {
                    self.stack = Some(StackOp::SetFrame(0));
                } else if ra == 1 {
                    self.stack = Some(StackOp::Lost);
                } else if ra == FRAME as usize {
                    self.stack = Some(StackOp::ClobberFrame);
                }
            }
            31 if i.xo10() == 467 && i.spr() == 9 => {
                self.ctr = self.regs[rd];
            }
            _ => {
                for w in gpr_writes(i).into_iter().flatten() {
                    set_write(&mut set, w);
                    if w == 1 {
                        self.stack = Some(StackOp::Lost);
                    } else if w == FRAME {
                        self.stack = Some(StackOp::ClobberFrame);
                    }
                }
            }
        }
        for (reg, value) in set {
            if let Some(r) = reg {
                self.regs[r as usize] = value;
            }
        }
    }
}

fn set_write(set: &mut [(Option<u32>, Option<Known>); 2], w: u32) {
    if set[0].0.is_none() {
        set[0] = (Some(w), None);
    } else {
        set[1] = (Some(w), None);
    }
}

impl Cursor for PpcCursor<'_> {
    fn seek(&mut self, offset: usize) {
        self.pos = offset;
        self.reset();
    }

    fn step(&mut self) -> Step {
        if std::mem::take(&mut self.after_call) {
            for r in [0usize, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] {
                self.regs[r] = None;
            }
            self.ctr = None;
        }
        let Some(w) = insn::word(self.bytes, self.pos) else {
            return Step { len: 0, flow: Flow::Invalid };
        };
        let va = self.va.wrapping_add(self.pos as u64);
        self.ins = Insn::new(w, va);
        self.pos += 4;
        let flow = match self.ins.flow() {
            PFlow::Next => Flow::Next,
            PFlow::Call(t) if helper_in(self.bytes, self.va, t) => Flow::Next,
            PFlow::Call(t) => Flow::Call(t),
            PFlow::Jump(t) if helper_in(self.bytes, self.va, t) => Flow::Return,
            PFlow::Jump(t) => Flow::Jump(t),
            PFlow::CallIndirect => match self.ctr {
                Some(k) if !k.slot && self.ins.xo10() == 528 => Flow::Call(k.value),
                _ => Flow::CallIndirect,
            },
            PFlow::JumpIndirect => match self.ctr {
                Some(k) if !k.slot => Flow::Jump(k.value),
                _ => Flow::JumpIndirect,
            },
            PFlow::CondJump(t) => Flow::CondJump(t),
            PFlow::Return => Flow::Return,
            PFlow::CondReturn => Flow::CondReturn,
            PFlow::Trap => Flow::Trap(Trap::Break),
            PFlow::Stop => Flow::Stop,
            PFlow::Invalid => return Step { len: 0, flow: Flow::Invalid },
        };
        if matches!(flow, Flow::JumpIndirect | Flow::CallIndirect) {
            self.slot = self.ctr.filter(|k| k.slot).map(|k| k.value);
        }
        let slot = self.slot;
        self.track();
        self.slot = slot;
        if matches!(flow, Flow::Call(_) | Flow::CallIndirect) {
            self.after_call = true;
        }
        Step { len: 4, flow }
    }

    fn constant_slot(&self) -> Option<u64> {
        self.slot
    }

    fn register_slot(&self) -> Option<u64> {
        None
    }

    fn address_operand(&self, _immediates: bool) -> Option<u64> {
        self.address
    }

    fn suspicious(&self, _relaxed: bool) -> bool {
        let i = self.ins;
        matches!((i.opcd(), i.xo10()), (19, 50) | (31, 146) | (31, 178) | (31, 83) | (31, 210) | (31, 242))
    }

    fn stack_op(&mut self) -> Option<StackOp> {
        self.stack
    }

    fn argument_constant(&self, index: usize) -> Option<(u64, u64)> {
        let k = self.regs.get(3 + index).copied().flatten()?;
        (!k.slot).then_some((k.value, k.at))
    }

    fn set_result(&mut self, value: u64) {
        self.regs[3] = Some(Known { value, at: self.ins.va, slot: false });
    }
}

fn read_be(image: &Image, va: u64, size: u8) -> Option<u64> {
    match size {
        1 => image.read_u8(va).map(u64::from),
        2 => image.read_u16(va).map(u64::from),
        4 => image.read_u32(va).map(u64::from),
        _ => None,
    }
}

fn chain_insns<'a>(
    code: &dyn Fn(u32, u32) -> Option<(&'a [u8], u64)>,
    chain: &[ChainBlock],
) -> Option<Vec<(Insn, usize)>> {
    let mut out = Vec::new();
    for (b, block) in chain.iter().enumerate() {
        let (bytes, va) = code(block.start, block.end)?;
        for k in 0..bytes.len() / 4 {
            out.push((Insn::new(insn::word(bytes, k * 4)?, va + k as u64 * 4), b));
        }
    }
    Some(out)
}

pub(crate) fn resolve<'a>(
    image: &Image,
    code: &dyn Fn(u32, u32) -> Option<(&'a [u8], u64)>,
    chain: &[ChainBlock],
    facts: &dyn Fn(u8) -> RegFact,
    check: &mut dyn TargetCheck,
) -> JumpProof {
    let unresolved = JumpProof::Unresolved { table_like: false, needs: 0, settled: false, pointer: false };
    let Some(list) = chain_insns(code, chain) else { return unresolved };
    let Some(&(last, _)) = list.last() else { return unresolved };
    if last.opcd() != 19 || last.xo10() != 528 {
        return unresolved;
    }
    let mut consts: [Option<u64>; 32] = [None; 32];
    for r in 0..32u8 {
        if let RegFact::Const(v) = facts(r) {
            consts[r as usize] = Some(v);
        }
    }
    #[derive(Clone, Copy)]
    enum Val {
        Unknown,
        Const(u64),
        Load { size: u8, base: u64, index: u32, at: u64 },
        Shifted { size: u8, base: u64, index: u32, at: u64, shift: u8 },
        Target { size: u8, table: u64, index: u32, at: u64, shift: u8, origin: u64 },
        Pointer,
    }
    let mut vals = [Val::Unknown; 32];
    for (r, c) in consts.iter().enumerate() {
        if let Some(c) = c {
            vals[r] = Val::Const(*c);
        }
    }
    let mut ctr = Val::Unknown;
    let mut bound: Option<(u32, u64)> = None;
    let mut compares: Vec<(u32, u32, u64)> = Vec::new();
    let mut version: [u32; 32] = core::array::from_fn(|r| r as u32);
    let mut next_version = 32u32;
    let mut index_source: Option<(u32, u32)> = None;
    let mut scaled_from: [Option<u32>; 32] = [None; 32];
    let n = list.len();
    for (k, &(i, block)) in list.iter().enumerate() {
        let (rd, ra, rb) = (i.rd(), i.ra(), i.rb());
        let copy = i.opcd() == 31 && i.xo10() == 444 && rd == rb;
        if i.opcd() == 31 && matches!(i.xo10(), 23 | 87 | 279) {
            let value = scaled_from[rb as usize].unwrap_or(version[rb as usize]);
            index_source = Some((rb, value));
        }
        let scaled = (i.opcd() == 21 && i.mb() == 0 && i.me() + i.sh() == 31).then(|| version[rd as usize]);
        if i.opcd() == 10 && i.w & 0x0020_0000 == 0 {
            compares.push((i.crfd(), version[ra as usize], i.uimm()));
        }
        if copy {
            version[ra as usize] = version[rd as usize];
            scaled_from[ra as usize] = scaled_from[rd as usize];
        } else {
            for w in gpr_writes(i).into_iter().flatten() {
                version[w as usize] = next_version;
                scaled_from[w as usize] = None;
                next_version += 1;
            }
            if let Some(source) = scaled {
                scaled_from[ra as usize] = Some(source);
            }
            if matches!(i.opcd(), 18 | 16) && i.lk() {
                for r in [0usize, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] {
                    version[r] = next_version;
                    next_version += 1;
                }
            }
        }
        let get = |v: &[Val; 32], r: u32| v[r as usize];
        let base = |v: &[Val; 32], r: u32| if r == 0 { Val::Const(0) } else { v[r as usize] };
        let new = match i.opcd() {
            14 | 15 => {
                let imm = if i.opcd() == 14 { i.simm() } else { i.simm() << 16 };
                match base(&vals, ra) {
                    Val::Const(c) => Some((rd, Val::Const(c.wrapping_add(imm as u64) & 0xffff_ffff))),
                    _ => Some((rd, Val::Unknown)),
                }
            }
            21 => match get(&vals, i.rd()) {
                Val::Load { size, base, index, at } if i.mb() == 0 && i.me() + i.sh() == 31 => {
                    Some((ra, Val::Shifted { size, base, index, at, shift: i.sh() as u8 }))
                }
                _ => Some((ra, Val::Unknown)),
            },
            32 if ra != 0 => Some((rd, Val::Pointer)),
            58 if i.w & 3 == 0 && ra != 0 => Some((rd, Val::Pointer)),
            24 => match (get(&vals, rd), i.uimm()) {
                (v, 0) => Some((ra, v)),
                (Val::Const(c), imm) => Some((ra, Val::Const(c | imm))),
                _ => Some((ra, Val::Unknown)),
            },
            10 if i.w & 0x0020_0000 == 0 => None,
            16 | 19 if k + 1 < n && (i.opcd() == 16 || (i.xo10() == 16 && !i.lk())) => {
                let exit = chain.get(block).map(|c| c.exit);
                let last_of_block = list.get(k + 1).is_some_and(|&(_, b)| b != block);
                if last_of_block {
                    let field = i.bi() / 4;
                    let bit = i.bi() % 4;
                    if let Some(&(_, reg, limit)) = compares.iter().rev().find(|c| c.0 == field) {
                        let on_true = i.bo() & 0x08 != 0;
                        let taken = exit == Some(ChainExit::Taken);
                        let continues_when_true = on_true == taken;
                        let count = match (bit, continues_when_true) {
                            (1, false) => Some(limit + 1),
                            (0, true) => Some(limit),
                            _ => None,
                        };
                        if let Some(count) = count {
                            bound = Some((reg, count));
                        }
                    }
                }
                None
            }
            31 => match i.xo10() {
                23 | 87 | 279 => {
                    let size = match i.xo10() {
                        23 => 4,
                        87 => 1,
                        _ => 2,
                    };
                    match base(&vals, ra) {
                        Val::Const(base) => Some((rd, Val::Load { size, base, index: rb, at: i.va })),
                        _ => Some((rd, Val::Unknown)),
                    }
                }
                266 => {
                    let (a, b) = (get(&vals, ra), get(&vals, rb));
                    let pick = |x: Val, y: Val| match (x, y) {
                        (Val::Const(origin), Val::Shifted { size, base, index, at, shift })
                        | (Val::Shifted { size, base, index, at, shift }, Val::Const(origin)) => {
                            Some(Val::Target { size, table: base, index, at, shift, origin })
                        }
                        (Val::Const(origin), Val::Load { size, base, index, at })
                        | (Val::Load { size, base, index, at }, Val::Const(origin)) => {
                            Some(Val::Target { size, table: base, index, at, shift: 0, origin })
                        }
                        _ => None,
                    };
                    Some((rd, pick(a, b).unwrap_or(Val::Unknown)))
                }
                444 if rd == rb => Some((ra, get(&vals, rd))),
                467 if i.spr() == 9 => {
                    ctr = get(&vals, rd);
                    None
                }
                _ => gpr_writes(i).into_iter().flatten().next().map(|w| (w, Val::Unknown)),
            },
            _ => gpr_writes(i).into_iter().flatten().next().map(|w| (w, Val::Unknown)),
        };
        if let Some((r, v)) = new {
            vals[r as usize] = v;
        }
        if matches!(i.opcd(), 18 | 16) && i.lk() {
            for r in [0usize, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] {
                vals[r] = Val::Unknown;
            }
        }
    }
    let (size, table, index, load_va, shift, origin) = match ctr {
        Val::Load { size: 4, base, index, at } => (4u8, base, index, at, 0u8, 0u64),
        Val::Target { size, table, index, at, shift, origin } => (size, table, index, at, shift, origin),
        Val::Pointer => {
            return JumpProof::Unresolved { table_like: false, needs: 0, settled: true, pointer: true };
        }
        _ => return unresolved,
    };
    let index_value = match index_source {
        Some((reg, value)) if reg == index => Some(value),
        _ => None,
    };
    let proven = bound.filter(|&(value, _)| Some(value) == index_value).map(|(_, count)| count);
    let entry = EntryEncoding { size, signed: false, shift, base: Va(origin) };
    let decode = |raw: u64| origin.wrapping_add(raw << shift) & 0xffff_ffff;
    let mut targets = Vec::new();
    let limit = match proven {
        Some(count) if count <= 1 << 16 => count,
        Some(_) => return unresolved,
        None if check.unproven_tables() => 512,
        None => return JumpProof::Unresolved { table_like: true, needs: 0, settled: false, pointer: false },
    };
    let end = check.next_table(table);
    for k in 0..limit {
        let at = table + k * size as u64;
        if proven.is_none() && end.is_some_and(|e| at >= e) {
            break;
        }
        let Some(raw) = read_be(image, at, size) else {
            if proven.is_some() {
                return unresolved;
            }
            break;
        };
        let target = if size == 4 && origin == 0 { raw } else { decode(raw) };
        if !check.plausible_target(target, proven.is_none()) {
            if proven.is_some() {
                return unresolved;
            }
            break;
        }
        targets.push(target);
    }
    if targets.len() < if proven.is_some() { 1 } else { 3 } {
        return unresolved;
    }
    let bytes = targets.len() as u64 * size as u64;
    JumpProof::Table(TableProof {
        table_va: table,
        entry,
        load_va,
        targets,
        truncated: proven.is_none(),
        extent: [(table, bytes), (0, 0)],
        needs: 0,
    })
}

impl Isa for Ppc {
    type Cursor<'a> = PpcCursor<'a>;

    fn cursor<'a>(bytes: &'a [u8], va: u64) -> PpcCursor<'a> {
        PpcCursor {
            bytes,
            va,
            pos: 0,
            ins: Insn::new(0, va),
            regs: [None; 32],
            ctr: None,
            after_call: false,
            address: None,
            stack: None,
            slot: None,
        }
    }

    fn padding_len(bytes: &[u8]) -> usize {
        let mut n = 0;
        while insn::word(bytes, n) == Some(0) {
            n += 4;
        }
        n
    }

    fn is_function_fill(_before: u8) -> bool {
        false
    }

    fn is_hotpatch_nop(_bytes: &[u8]) -> bool {
        false
    }

    fn scan_slot_jumps(bytes: &[u8], va: u64, from: usize, to: usize, found: &mut dyn FnMut(usize, u64)) {
        let mut at = from & !3;
        while at + 16 <= to.min(bytes.len()) {
            let w = |k: usize| insn::word(bytes, at + k * 4).unwrap_or(0);
            if w(0) & 0xffff_0000 == 0x3d60_0000
                && w(1) & 0xffff_0000 == 0x816b_0000
                && w(2) == 0x7d69_03a6
                && w(3) == 0x4e80_0420
            {
                let ha = (w(0) & 0xffff) as u64;
                let lo = insn::sext(w(1) & 0xffff, 16) as u64;
                let slot = (ha << 16).wrapping_add(lo) & 0xffff_ffff;
                found(at, slot);
            }
            at += 4;
        }
        let _ = va;
    }

    fn resolve_jump<'a>(
        image: &Image,
        code: &dyn Fn(u32, u32) -> Option<(&'a [u8], u64)>,
        chain: &[ChainBlock],
        facts: &dyn Fn(u8) -> RegFact,
        check: &mut dyn TargetCheck,
    ) -> JumpProof {
        resolve(image, code, chain, facts, check)
    }

    fn block_effect(bytes: &[u8], va: u64, reg: u8, _win64: bool) -> RegEffect {
        let mut cursor = Ppc::cursor(bytes, va);
        let mut effect = RegEffect::Keep;
        while cursor.pos + 4 <= bytes.len() {
            let step = cursor.step();
            if step.flow == Flow::Invalid {
                return RegEffect::Set(RegFact::Unknown);
            }
            let i = cursor.ins;
            let writes = gpr_writes(i).into_iter().flatten().any(|w| w == reg as u32);
            let call = matches!(step.flow, Flow::Call(_) | Flow::CallIndirect);
            if call && matches!(reg, 0 | 3..=12) {
                effect = RegEffect::Set(RegFact::Unknown);
            } else if writes {
                effect = match cursor.regs[reg as usize & 31] {
                    Some(k) if !k.slot => RegEffect::Set(RegFact::Const(k.value)),
                    _ => RegEffect::Set(RegFact::Unknown),
                };
            }
        }
        effect
    }

    fn unwind_depth(_image: &Image, _hint: &FuncHint) -> Option<(u32, i32)> {
        None
    }

    fn tail_pops_frame(bytes: &[u8]) -> bool {
        for k in 0..64 {
            let Some(w) = insn::word(bytes, k * 4) else { return false };
            let i = Insn::new(w, 0);
            match i.opcd() {
                32 if i.rd() == 1 && i.ra() == 1 && i.simm() == 0 => return true,
                14 if i.rd() == 1 && i.ra() == 1 && i.simm() > 0 => return true,
                18 if !i.lk() => return false,
                19 if i.xo10() == 16 && i.w & 0x0280_0000 == 0x0280_0000 => return false,
                _ => {}
            }
        }
        false
    }

    fn thunk_shape(bytes: &[u8], va: u64) -> Option<Thunk> {
        let words: Vec<u32> = (0..bytes.len() / 4).filter_map(|k| insn::word(bytes, k * 4)).collect();
        let direct = |w: u32, at: u64| {
            let i = Insn::new(w, at);
            (i.opcd() == 18 && !i.lk()).then(|| i.branch_target()).flatten().map(Va)
        };
        match words.as_slice() {
            [j] => direct(*j, va).map(|target| Thunk::Jump { target }),
            [adjust, j] => {
                let a = Insn::new(*adjust, va);
                let target = direct(*j, va + 4)?;
                (a.opcd() == 14 && a.rd() == 3 && a.ra() == 3)
                    .then(|| Thunk::ThisAdjust { target, delta: a.simm() as i32 })
            }
            _ => None,
        }
    }
}
