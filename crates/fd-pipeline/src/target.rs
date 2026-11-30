use std::sync::atomic::{AtomicBool, Ordering};

use fd_ir::{AbiDesc, IsaDesc, RegSet};

static PPC: AtomicBool = AtomicBool::new(false);

pub(crate) fn set_ppc(on: bool) {
    PPC.store(on, Ordering::Relaxed);
}

pub fn is_ppc() -> bool {
    PPC.load(Ordering::Relaxed)
}

pub fn isa() -> &'static IsaDesc {
    if is_ppc() { &fd_ppc::ISA } else { &fd_x86::ISA }
}

pub(crate) fn call_sets(abi: &AbiDesc) -> (RegSet, RegSet) {
    if abi.name == fd_ppc::XBOX360.name { fd_ppc::call_sets(abi) } else { fd_x86::call_sets(abi) }
}

pub(crate) fn status_flags() -> RegSet {
    if is_ppc() { RegSet::EMPTY } else { fd_x86::regs::STATUS_FLAG_SET }
}
