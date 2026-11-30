use fd_core::{BlockEnd, CallSite, DiagCode, Diagnostic, EdgeKind, FgBlock, FuncGraph, Va};
use fd_ir::{AbiDesc, Block, Builder, Function, Inst, RegId, RegSet, SiteData, TrapKind, Ty, UndefReason};
use fd_x86::{CallResolver, CodeSource, LiftOptions, LiftStats};

use crate::insn::{self, HelperEnd, Insn, PFlow};
use crate::regs::{self, CTR, ISA, LR, R1};

pub struct LiftScratch {
    pub diagnostics: Vec<Diagnostic>,
    unlifted: Vec<(u32, u32)>,
    pub(crate) call_reads: Vec<RegId>,
    pub(crate) return_reads: Vec<RegId>,
    pub(crate) tail_reads: Vec<RegId>,
    pub(crate) site_reads: Vec<RegId>,
    pub(crate) regs: Vec<RegId>,
    call_writes: RegSet,
    call_clobbers: RegSet,
    cases: Vec<(u64, Block)>,
    words: Vec<Insn>,
}

impl Default for LiftScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl LiftScratch {
    pub fn new() -> Self {
        LiftScratch {
            diagnostics: Vec::new(),
            unlifted: Vec::new(),
            call_reads: Vec::new(),
            return_reads: Vec::new(),
            tail_reads: Vec::new(),
            site_reads: Vec::new(),
            regs: Vec::new(),
            call_writes: RegSet::EMPTY,
            call_clobbers: RegSet::EMPTY,
            cases: Vec::new(),
            words: Vec::new(),
        }
    }

    pub fn unlifted(&self) -> &[(u32, u32)] {
        &self.unlifted
    }

    pub fn clear_unlifted(&mut self) {
        self.unlifted.clear();
    }

    pub(crate) fn count_unlifted(&mut self, key: u32) {
        match self.unlifted.binary_search_by_key(&key, |&(k, _)| k) {
            Ok(at) => self.unlifted[at].1 += 1,
            Err(at) => self.unlifted.insert(at, (key, 1)),
        }
    }
}

const VMX_KEY: u32 = 1 << 26;

pub fn unlifted_name(key: u32) -> String {
    match key >> 26 {
        1 => {
            crate::vmx_decode::ALL.get((key & 0x3ff_ffff) as usize).map_or("vmx?", |op| op.name()).to_string()
        }
        opcd => format!("op{opcd}/{}", (key >> 1) & 0x3ff),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Class {
    Exact,
    Intrinsic,
    Unknown,
}

pub(crate) struct Lifter<'f, 's, 'c, 'r> {
    pub b: Builder<'f>,
    pub abi: &'s AbiDesc,
    pub scratch: &'s mut LiftScratch,
    pub code: &'s dyn Fn(Va, usize) -> Option<&'c [u8]>,
    pub resolver: Option<&'r dyn CallResolver>,
    pub ins: Insn,
    pub class: Class,
    pub selector: Option<Inst>,
    pub load_va: Option<u64>,
    pub load_shift: u32,
    pub frame: Option<u64>,
}

const INDIRECT_JUMP_READS: [RegId; 32] = {
    let mut out = [R1; 32];
    let mut i = 0;
    let mut n = 0;
    while i < 32 {
        if i != 1 {
            out[n] = regs::gpr(i);
            n += 1;
        }
        i += 1;
    }
    out[31] = R1;
    out
};

#[inline]
fn ir_block(block: FgBlock) -> Block {
    Block::from_u32(block.as_u32())
}

pub fn lift<'c>(
    graph: &FuncGraph,
    code: &impl CodeSource<'c>,
    abi: &AbiDesc,
    out: &mut Function,
    scratch: &mut LiftScratch,
) -> LiftStats {
    lift_with(graph, code, abi, &LiftOptions::default(), out, scratch)
}

pub fn lift_with<'c>(
    graph: &FuncGraph,
    code: &impl CodeSource<'c>,
    abi: &AbiDesc,
    options: &LiftOptions,
    out: &mut Function,
    scratch: &mut LiftScratch,
) -> LiftStats {
    out.reset(&ISA);
    out.va = graph.entry();
    scratch.diagnostics.clear();
    abi.call_reads(&mut scratch.call_reads);
    abi.return_reads(&mut scratch.return_reads);
    abi.tail_call_reads(&mut scratch.tail_reads);
    (scratch.call_writes, scratch.call_clobbers) = crate::abi::call_sets(abi);
    let fetch = |va: Va, len: usize| code.code(va, len);
    let mut stats = LiftStats::default();
    {
        let mut lifter = Lifter {
            b: Builder::new(out),
            abi,
            scratch,
            code: &fetch,
            resolver: options.resolver,
            ins: Insn::new(0, 0),
            class: Class::Exact,
            selector: None,
            load_va: None,
            load_shift: 0,
            frame: frame_size(graph, &fetch),
        };
        for _ in graph.blocks().ids() {
            lifter.b.new_block();
        }
        for id in graph.blocks().ids() {
            lift_block(&mut lifter, graph, id, &mut stats);
        }
    }
    if let Some(entry) = graph.entry_block() {
        out.set_entry(ir_block(entry));
    }
    stats.ir_insts = out.num_live_insts() as u32;
    stats.ir_blocks = out.num_live_blocks() as u32;
    stats
}

fn frame_size<'c>(graph: &FuncGraph, fetch: &dyn Fn(Va, usize) -> Option<&'c [u8]>) -> Option<u64> {
    let mut found = None;
    for id in graph.blocks().ids() {
        let data = graph.block(id);
        let len = data.end.0.saturating_sub(data.start.0) as usize;
        let Some(bytes) = fetch(data.start, len) else { continue };
        for k in 0..len / 4 {
            let Some(w) = insn::word(bytes, k * 4) else { break };
            let i = Insn::new(w, data.start.0 + k as u64 * 4);
            let grow = match i.opcd() {
                37 if i.rd() == 1 && i.ra() == 1 => Some(i.simm()),
                62 if i.rd() == 1 && i.ra() == 1 && w & 3 == 1 => Some(i.ds()),
                _ => None,
            };
            if let Some(d) = grow.filter(|&d| d < 0) {
                match found {
                    None => found = Some(d.unsigned_abs()),
                    Some(f) if f == d.unsigned_abs() => {}
                    Some(_) => return None,
                }
            }
        }
    }
    found
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Outcome {
    Continues,
    Terminated,
}

fn lift_block(lifter: &mut Lifter<'_, '_, '_, '_>, graph: &FuncGraph, id: FgBlock, stats: &mut LiftStats) {
    let data = *graph.block(id);
    lifter.b.switch_to(ir_block(id));
    lifter.selector = None;
    (lifter.load_va, lifter.load_shift) = match data.end_kind {
        BlockEnd::Switch { table } => {
            let t = graph.table(table);
            (Some(t.load_va.0), t.entry.size.trailing_zeros())
        }
        _ => (None, 0),
    };
    let len = data.end.0.saturating_sub(data.start.0) as usize;
    let mut words = core::mem::take(&mut lifter.scratch.words);
    words.clear();
    let mut stop = None;
    match (lifter.code)(data.start, len) {
        Some(bytes) if len.is_multiple_of(4) => {
            for k in 0..len / 4 {
                let w = insn::word(bytes, k * 4).unwrap_or(0);
                words.push(Insn::new(w, data.start.0 + k as u64 * 4));
            }
        }
        _ => stop = Some((data.start, DiagCode::Truncated)),
    }
    let calls = graph.calls(id);
    let mut calls = calls.iter().peekable();
    let mut terminated = false;
    let count = words.len();
    for (k, &ins) in words.iter().enumerate() {
        lifter.ins = ins;
        lifter.class = Class::Exact;
        lifter.b.set_va(Va(ins.va));
        stats.machine_insts += 1;
        while calls.next_if(|site| site.va.0 < ins.va).is_some() {}
        let call = calls.next_if(|site| site.va.0 == ins.va);
        let last = k + 1 == count;
        let outcome =
            if last { lift_last(lifter, graph, id, data.end_kind, call) } else { lift_inner(lifter, call) };
        match lifter.class {
            Class::Exact => stats.exact += 1,
            Class::Intrinsic => stats.intrinsic += 1,
            Class::Unknown => stats.unknown += 1,
        }
        if outcome == Outcome::Terminated {
            terminated = true;
            if !last {
                lifter.diag(Diagnostic::error(DiagCode::GraphMismatch, Some(Va(ins.va))).with_message(
                    "the block continues after an instruction that leaves it; the rest is not lifted",
                ));
            }
            break;
        }
    }
    lifter.scratch.words = words;
    if terminated {
        return;
    }
    if let Some((at, code)) = stop {
        lifter.diag(Diagnostic::error(code, Some(at)));
        lifter.b.set_va(at);
        lifter.unresolved_jump_to(at.0);
        return;
    }
    lifter.b.set_va(Va(data.end.0.wrapping_sub(4)));
    match (data.end_kind, graph.succs(id).first()) {
        (BlockEnd::Fallthrough, Some(edge)) => {
            lifter.b.jump(ir_block(edge.target));
        }
        (BlockEnd::CondJump | BlockEnd::CondTailCall { .. } | BlockEnd::CondReturn, Some(_)) => {
            let next = graph.succs(id).iter().find(|e| e.kind == EdgeKind::CondNotTaken);
            match next {
                Some(edge) => {
                    lifter.b.jump(ir_block(edge.target));
                }
                None => lifter.unresolved_jump_to(data.end.0),
            }
        }
        (BlockEnd::Invalid, _) => {
            lifter.diag(Diagnostic::warning(DiagCode::InvalidInstruction, Some(data.end)));
            lifter.unresolved_jump_to(data.end.0);
        }
        (BlockEnd::Trap, _) => {
            lifter.b.trap(TrapKind::Other);
        }
        (BlockEnd::FallOut { target }, _) => {
            let callee = lifter.code(target.0);
            lifter.tail_call(callee, Some(target));
        }
        _ => lifter.unresolved_jump_to(data.end.0),
    }
}

fn lift_inner(lifter: &mut Lifter<'_, '_, '_, '_>, call: Option<&CallSite>) -> Outcome {
    let ins = lifter.ins;
    match ins.flow() {
        PFlow::Next | PFlow::Trap => {
            lifter.lift_plain();
            Outcome::Continues
        }
        PFlow::Call(target) => {
            if let Some(helper) = lifter.helper(target) {
                return lifter.inline_helper(target, helper, false);
            }
            lift_call(lifter, call, false)
        }
        PFlow::CallIndirect => lift_call(lifter, call, false),
        PFlow::CondJump(target) => {
            lifter.diag(
                Diagnostic::error(DiagCode::GraphMismatch, Some(Va(ins.va)))
                    .with_message("conditional jump inside a block"),
            );
            let cond = lifter.branch_condition();
            let taken = lifter.b.new_block();
            let next = lifter.b.new_block();
            lifter.b.branch(cond, taken, next);
            lifter.b.switch_to(taken);
            lifter.unresolved_jump_to(target);
            lifter.b.switch_to(next);
            Outcome::Continues
        }
        PFlow::Return => lift_ret(lifter),
        PFlow::Jump(target) => {
            if let Some(helper) = lifter.helper(target) {
                return lifter.inline_helper(target, helper, true);
            }
            lifter.diag(Diagnostic::warning(DiagCode::UnresolvedIndirectJump, Some(Va(ins.va))));
            lifter.unresolved_jump_to(target);
            Outcome::Terminated
        }
        PFlow::JumpIndirect => {
            let ctr = lifter.target_reg(CTR);
            lifter.b.indirect_jump(ctr, &INDIRECT_JUMP_READS, &[]);
            Outcome::Terminated
        }
        PFlow::CondReturn | PFlow::Stop | PFlow::Invalid => {
            lifter.unknown_effect();
            Outcome::Continues
        }
    }
}

fn lift_last(
    lifter: &mut Lifter<'_, '_, '_, '_>,
    graph: &FuncGraph,
    id: FgBlock,
    end: BlockEnd,
    call: Option<&CallSite>,
) -> Outcome {
    let ins = lifter.ins;
    let succs = graph.succs(id);
    let flow = ins.flow();
    match (end, flow) {
        (BlockEnd::Jump, PFlow::Jump(_) | PFlow::JumpIndirect) if succs.len() == 1 => {
            lifter.b.jump(ir_block(succs[0].target));
            Outcome::Terminated
        }
        (BlockEnd::CondJump, PFlow::CondJump(_)) if succs.len() == 2 => {
            let cond = lifter.branch_condition();
            lifter.b.branch(cond, ir_block(succs[0].target), ir_block(succs[1].target));
            Outcome::Terminated
        }
        (BlockEnd::CondTailCall { target }, PFlow::CondJump(_)) if succs.len() == 1 => {
            let cond = lifter.branch_condition();
            let taken = lifter.b.new_block();
            lifter.b.branch(cond, taken, ir_block(succs[0].target));
            lifter.b.switch_to(taken);
            let callee = lifter.code(target.0);
            lifter.tail_call(callee, Some(target));
            Outcome::Terminated
        }
        (BlockEnd::CondFallOut { target }, PFlow::CondJump(_)) if succs.len() == 1 => {
            let cond = lifter.branch_condition();
            let not_taken = lifter.b.new_block();
            lifter.b.branch(cond, ir_block(succs[0].target), not_taken);
            lifter.b.switch_to(not_taken);
            let callee = lifter.code(target.0);
            lifter.tail_call(callee, Some(target));
            Outcome::Terminated
        }
        (BlockEnd::CondReturn, PFlow::CondReturn) if succs.len() == 1 => {
            let cond = lifter.branch_condition();
            let taken = lifter.b.new_block();
            lifter.b.branch(cond, taken, ir_block(succs[0].target));
            lifter.b.switch_to(taken);
            lift_ret(lifter)
        }
        (BlockEnd::Switch { .. }, PFlow::JumpIndirect) => lift_switch(lifter, graph, id),
        (BlockEnd::Return, PFlow::Return) => lift_ret(lifter),
        (BlockEnd::Return, PFlow::Jump(target)) => match lifter.helper(target) {
            Some(helper) => lifter.inline_helper(target, helper, true),
            None => {
                let callee = lifter.code(target);
                lifter.tail_call(callee, Some(Va(target)));
                Outcome::Terminated
            }
        },
        (BlockEnd::TailCall { target }, PFlow::Jump(t)) => {
            if let Some(helper) = lifter.helper(t) {
                return lifter.inline_helper(t, helper, true);
            }
            let direct = target.or(Some(Va(t)));
            let callee = lifter.code(t);
            lifter.tail_call(callee, direct);
            Outcome::Terminated
        }
        (BlockEnd::TailCall { target }, PFlow::JumpIndirect) => {
            let ctr = lifter.target_reg(CTR);
            lifter.tail_call(ctr, target);
            Outcome::Terminated
        }
        (BlockEnd::IndirectJump, PFlow::JumpIndirect) => {
            lifter.diag(Diagnostic::warning(DiagCode::UnresolvedIndirectJump, Some(Va(ins.va))));
            let ctr = lifter.target_reg(CTR);
            lifter.b.indirect_jump(ctr, &INDIRECT_JUMP_READS, &[]);
            Outcome::Terminated
        }
        (BlockEnd::Trap, PFlow::Trap) => {
            lifter.b.trap(TrapKind::Breakpoint);
            Outcome::Terminated
        }
        (BlockEnd::NoReturnCall, PFlow::Call(_) | PFlow::CallIndirect) => lift_call(lifter, call, true),
        (BlockEnd::Fallthrough | BlockEnd::FallOut { .. } | BlockEnd::Invalid | BlockEnd::Unknown, _) => {
            let outcome = lift_inner(lifter, call);
            if outcome == Outcome::Continues && matches!(flow, PFlow::Stop) {
                lifter.unresolved_jump_undef();
                return Outcome::Terminated;
            }
            outcome
        }
        _ => {
            lifter.diag(
                Diagnostic::error(DiagCode::GraphMismatch, Some(Va(ins.va)))
                    .with_message("the block's last instruction does not match how the graph says it ends"),
            );
            let outcome = lift_inner(lifter, call);
            if outcome == Outcome::Continues && matches!(end, BlockEnd::Jump) && succs.len() == 1 {
                lifter.b.jump(ir_block(succs[0].target));
                return Outcome::Terminated;
            }
            outcome
        }
    }
}

fn lift_call(lifter: &mut Lifter<'_, '_, '_, '_>, site: Option<&CallSite>, last_noreturn: bool) -> Outcome {
    let ins = lifter.ins;
    let (target, static_target) = match ins.flow() {
        PFlow::Call(t) => (lifter.code(t), Some(Va(t))),
        _ if ins.opcd() == 19 && ins.xo10() == 528 => (lifter.target_reg(CTR), None),
        _ => (lifter.target_reg(LR), None),
    };
    let direct = site.and_then(|s| s.target).or(static_target);
    let mut noreturn = site.is_some_and(|s| s.noreturn) || last_noreturn;
    let spec = lifter.resolver.and_then(|r| r.resolve(Va(ins.va), direct, false));
    match spec {
        None => {
            let (writes, clobbers) = (lifter.scratch.call_writes, lifter.scratch.call_clobbers);
            let site = SiteData::call(direct, noreturn, writes).with_clobbers(clobbers);
            let reads = core::mem::take(&mut lifter.scratch.call_reads);
            lifter.b.call(target, site, &reads, &[]);
            lifter.scratch.call_reads = reads;
        }
        Some(spec) => {
            noreturn |= spec.noreturn;
            let always = RegSet::from_regs(&[LR]).difference(spec.writes);
            let site = SiteData::call(direct, noreturn, spec.writes)
                .with_clobbers(spec.clobbers.difference(spec.writes).union(always));
            let reads = lifter.spec_reads(spec.reads, false);
            lifter.b.call(target, site, &reads, &[]);
            lifter.scratch.site_reads = reads;
        }
    }
    if noreturn {
        lifter.b.unreachable();
        Outcome::Terminated
    } else {
        Outcome::Continues
    }
}

fn lift_ret(lifter: &mut Lifter<'_, '_, '_, '_>) -> Outcome {
    let reads = core::mem::take(&mut lifter.scratch.return_reads);
    lifter.b.ret(&reads, &[]);
    lifter.scratch.return_reads = reads;
    Outcome::Terminated
}

fn lift_switch(lifter: &mut Lifter<'_, '_, '_, '_>, graph: &FuncGraph, id: FgBlock) -> Outcome {
    let ins = lifter.ins;
    let succs = graph.succs(id);
    let Some(selector) = lifter.selector.filter(|_| !succs.is_empty()) else {
        lifter.diag(
            Diagnostic::warning(DiagCode::UnresolvedIndirectJump, Some(Va(ins.va)))
                .with_message("jump table without a selector in the block"),
        );
        let ctr = lifter.target_reg(CTR);
        lifter.b.indirect_jump(ctr, &INDIRECT_JUMP_READS, &[]);
        return Outcome::Terminated;
    };
    let mut cases = core::mem::take(&mut lifter.scratch.cases);
    cases.clear();
    cases.extend(succs.iter().enumerate().map(|(i, edge)| (i as u64, ir_block(edge.target))));
    let bound_proven = match graph.block(id).end_kind {
        BlockEnd::Switch { table } => graph.table(table).bound_proven,
        _ => false,
    };
    let default = lifter.b.new_block();
    lifter.b.switch(selector, &cases, default);
    lifter.scratch.cases = cases;
    lifter.b.switch_to(default);
    if bound_proven {
        lifter.b.unreachable();
    } else {
        lifter.unresolved_jump_undef();
    }
    Outcome::Terminated
}

impl Lifter<'_, '_, '_, '_> {
    pub(crate) fn diag(&mut self, diagnostic: Diagnostic) {
        self.scratch.diagnostics.push(diagnostic);
    }

    pub(crate) fn c(&mut self, value: u64) -> Inst {
        self.b.iconst(Ty::I64, value)
    }

    pub(crate) fn code(&mut self, value: u64) -> Inst {
        self.b.iconst(Ty::I32, value & 0xffff_ffff)
    }

    pub(crate) fn target_reg(&mut self, reg: RegId) -> Inst {
        let v = self.b.get_reg(reg);
        self.b.trunc(Ty::I32, v)
    }

    fn unresolved_jump_to(&mut self, target: u64) {
        let target = self.code(target);
        self.b.indirect_jump(target, &INDIRECT_JUMP_READS, &[]);
    }

    fn unresolved_jump_undef(&mut self) {
        let target = self.b.undef(Ty::I32, UndefReason::Other);
        self.b.indirect_jump(target, &INDIRECT_JUMP_READS, &[]);
    }

    fn tail_call(&mut self, target: Inst, direct: Option<Va>) {
        let spec = self.resolver.and_then(|r| r.resolve(Va(self.ins.va), direct, true));
        match spec {
            None => {
                let reads = core::mem::take(&mut self.scratch.tail_reads);
                self.b.tail_call(target, direct, &reads, &[]);
                self.scratch.tail_reads = reads;
            }
            Some(spec) => {
                let reads = self.spec_reads(spec.reads, true);
                self.b.tail_call(target, direct, &reads, &[]);
                self.scratch.site_reads = reads;
            }
        }
    }

    fn spec_reads(&mut self, reads: &[RegId], tail: bool) -> Vec<RegId> {
        let mut list = core::mem::take(&mut self.scratch.site_reads);
        list.clear();
        let mut seen = RegSet::EMPTY;
        let callee_saved = if tail { self.abi.callee_saved } else { RegSet::EMPTY };
        let sp = self.abi.sp;
        for reg in reads.iter().copied().chain(callee_saved.iter()).chain([sp]) {
            if ISA.reg(reg).is_some() && reg != sp && seen.insert(reg) {
                list.push(reg);
            }
        }
        list.push(sp);
        list
    }

    pub(crate) fn helper(&self, target: u64) -> Option<insn::Helper> {
        let bytes = (self.code)(Va(target), insn::MAX_HELPER_INSNS * 4)
            .or_else(|| (self.code)(Va(target), 64))
            .or_else(|| (self.code)(Va(target), 32))?;
        insn::helper_at(bytes, 0, target)
    }

    fn inline_helper(&mut self, target: u64, helper: insn::Helper, jump: bool) -> Outcome {
        let call = self.ins;
        let Some(bytes) = (self.code)(Va(target), helper.len as usize) else {
            self.unknown_effect();
            return Outcome::Continues;
        };
        let n = helper.len as usize / 4;
        for k in 0..n - 1 {
            let w = insn::word(bytes, k * 4).unwrap_or(0);
            self.ins = Insn::new(w, target + k as u64 * 4);
            self.lift_plain();
        }
        self.ins = call;
        if jump {
            return lift_ret(self);
        }
        if helper.end == HelperEnd::RestoreLinkAndReturn {
            return lift_ret(self);
        }
        let next = self.c(call.va.wrapping_add(4));
        self.b.set_reg(LR, next);
        Outcome::Continues
    }

    pub(crate) fn lift_plain(&mut self) {
        if self.exec().is_err() {
            self.unknown_effect();
        }
    }

    pub(crate) fn unknown_effect(&mut self) {
        let ins = self.ins;
        let (mut reads, mut writes) = (RegSet::EMPTY, RegSet::EMPTY);
        let mut mem = fd_ir::MemEffect::ReadWrite;
        let gpr = |n: u32| regs::gpr(n);
        let all_cr = (0..32).fold(RegSet::EMPTY, |s, i| s.union(RegSet::from_regs(&[regs::crbit(i)])));
        let xer = RegSet::from_regs(&[regs::CA, regs::OV, regs::SO]);
        match ins.opcd() {
            4..=6 => {
                for v in 0..128 {
                    reads.insert(regs::vr(v));
                    writes.insert(regs::vr(v));
                }
                reads.insert(gpr(ins.ra()));
                reads.insert(gpr(ins.rb()));
                reads.insert(regs::VSCR);
                writes.insert(regs::VSCR);
                for i in 24..28 {
                    writes.insert(regs::crbit(i));
                }
            }
            59 | 63 => {
                for f in [ins.rd(), ins.ra(), ins.rb(), ins.rc_reg()] {
                    reads.insert(regs::fpr(f));
                }
                reads.insert(regs::FPSCR);
                writes.insert(regs::fpr(ins.rd()));
                writes.insert(regs::FPSCR);
                writes = writes.union(all_cr);
                mem = fd_ir::MemEffect::None;
            }
            31 if matches!(ins.xo10(), 6 | 7 | 38 | 39 | 71 | 103 | 359 | 519 | 551 | 775 | 807) => {
                reads.insert(gpr(ins.ra()));
                reads.insert(gpr(ins.rb()));
                writes.insert(regs::vr(ins.rd()));
                mem = fd_ir::MemEffect::Read;
            }
            31 if matches!(ins.xo10(), 135 | 167 | 199 | 231 | 487 | 647 | 679 | 903 | 935) => {
                reads.insert(gpr(ins.ra()));
                reads.insert(gpr(ins.rb()));
                reads.insert(regs::vr(ins.rd()));
            }
            _ => {
                for n in 0..32 {
                    reads.insert(gpr(n));
                }
                reads = reads.union(xer).union(all_cr);
                writes.insert(gpr(ins.rd()));
                writes.insert(gpr(ins.ra()));
                writes = writes.union(xer).union(all_cr);
                writes.insert(regs::FPSCR);
                writes.insert(regs::fpr(ins.rd()));
                writes.remove(R1);
                if ins.rd() == 1 || ins.ra() == 1 {
                    writes.insert(R1);
                }
            }
        }
        self.scratch.regs.clear();
        self.scratch.regs.extend(reads.iter());
        let list = core::mem::take(&mut self.scratch.regs);
        self.b.unknown(SiteData::unknown(fd_ir::UnknownReason::Unlifted, mem, writes), &list, &[]);
        self.scratch.regs = list;
        self.class = Class::Unknown;
        let key = match crate::vmx_decode::decode(ins.w) {
            Some(op) => VMX_KEY | op as u32,
            None => match ins.opcd() {
                19 | 31 | 59 | 63 => ins.w & 0xfc00_07fe,
                30 => ins.w & 0xfc00_001e,
                _ => ins.w & 0xfc00_0000,
            },
        };
        self.scratch.count_unlifted(key);
        self.scratch.diagnostics.push(Diagnostic::warning(DiagCode::UnliftedInstruction, Some(Va(ins.va))));
    }
}
