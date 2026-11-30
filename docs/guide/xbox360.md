# Xbox 360 executables

This page shows how to decompile an Xbox 360 game executable (`default.xex`), and what is different from x86-64 input.

fast-decomp reads XEX2 files directly:

- It decrypts and decompresses the image, and binds the kernel and XAM imports by name.
- It decompiles the Xenon CPU's 64-bit PowerPC code, VMX128 vector instructions included.
- Every command in the [command line reference](../reference/CLI.md) works on it: `export`, `decompile`, `disasm`, `selfcheck`, `serve`, `mcp` and projects.

## What you need

- fast-decomp built as in [Getting started](getting-started.md).
- A retail or devkit `default.xex` (or any other `.xex` module) from a game you own.
  - It can be encrypted with the retail or the devkit key.
  - It can be uncompressed, or compressed with the basic or normal (LZX) scheme.

## Decompile a game

1. Copy `default.xex` out of your game's disc image or installed title into an empty folder.
   - Give fast-decomp the `.xex` itself. An image already extracted from it (a PE32 file for machine `0x01f2`) is refused with `unsupported file: PE32 (32-bit) image for machine 0x01f2`.
1. Run `fast-decomp info default.xex`.
   - The first lines name the format, the compiler and the base address:

     <!-- skip: needs an Xbox 360 executable -->
     ```
     format       Xex, Ppc64, ABI Xbox360
     compiler     msvc (an Xbox 360 XEX2 image (the Xbox 360 SDK compiler))
     image base   0x82000000
     ```

   - `imports` lists the libraries the game calls (`xboxkrnl.exe`, `xam.xex`), and `hints` counts the `.pdata` entries used to find functions.
   - If you see `image does not decrypt or decompress with a known key`, the file is damaged or uses a key fast-decomp does not know.
   - If you see `unsupported file: XEX2 compression N`, the file uses a compression scheme other than none, basic or normal.
1. Run `fast-decomp export default.xex --out decomp`.
   - The last line counts the functions and ends with `0 internal errors, 0 verify failures, 0 size cut-offs`.
   - The output has the same layout as for any other binary: one file per function under `decomp/functions/`, plus `index.tsv`, `globals.h`, `globals.tsv` and `fd_prelude.h`.
   - A game of 56,000 functions (13 MB of code) takes about 2 seconds on a 16-core desktop and peaks at about 650 MB of memory.
1. Run `fast-decomp selfcheck default.xex`.
   - It checks every function the same way as on x86-64: the lifted code, the optimized code, the analyzed code and the printed C must compute the same results in the interpreters.
   - The last line reads `PASS` when every function passed.
   - If a function fails, it is listed on a line starting `FAIL <address> <name>`, and the last line reads `FAIL`. Run `fast-decomp decompile default.xex --address <address>` to see it, and include that output when you report the failure.

## How the output differs from x86-64

| Topic | On Xbox 360 |
| --- | --- |
| Registers | `r0`-`r31`, `f0`-`f31`, `v0`-`v127` and the condition register bits. fast-decomp models arguments in `r3`-`r10` and `f1`-`f8`, and results in `r3`, `f1` or `v2`. |
| Pointers | 32 bits. Addresses print as `uint32_t`, and casts like `(uint32_t)a1` mark a pointer passed whole to a callee. |
| Byte order | Memory is big-endian. Loads and stores in the C read the value as the program sees it, with no byte swaps. |
| Calls | A floating-point argument also uses up the integer register at its position: `f(p, 1.0, 2.0, n)` passes `p` in `r3` and `n` in `r6`. Stack arguments start at `sp+0x50`. |
| Imports | Kernel, XAM and debug-monitor functions are named by ordinal (`NtCreateFile`, `XamShowMessageBoxUI`). The names come from Xenia's export tables. |
| Disassembly | `disasm` prints PowerPC mnemonics with simplified forms (`mr`, `li`, `blr`). |

## Limits

- Classes, vtables, RTTI and library signatures are recovered for x86-64 only. On Xbox 360 these report nothing, and virtual calls print as `VCALL(p, slot)`.
- A few indirect jumps per game stay unresolved and print as `__indirect_jump(...)`: on the game this was tested on, 27 out of 3.36 million instructions.
- `selfcheck` checks that the stages agree with each other, not with the console. The lifter has not been compared with a hardware or emulator trace. Its vector decoder is tested against the independent [`powerpc`](https://crates.io/crates/powerpc) crate.

<details>
<summary>Technical details (optional)</summary>

- `crates/fd-image/src/xex.rs` reads XEX2 headers, unwraps the session key with the retail or devkit key (AES-128), and decompresses the basic or LZX image. The import thunks are bound to names from `crates/fd-image/data/xbox_exports.tsv`.
- `crates/fd-ppc` holds the register file, the ABI, the lifter and the semantics of the integer, floating-point, VMX and VMX128 instructions. `scripts/gen_vmx_decode.py` generates its vector decoder from Xenia's opcode tables, and `scripts/gen_xbox_exports.py` generates the export table.
- `crates/fd-discover/src/ppc.rs` finds functions from `.pdata`, calls and leaf-function unwinding, and proves switch tables.
- Leaf functions have no `.pdata` entry, so discovery unwinds them from their code.
- Shared MSVC `__finally` epilogues that restore the stack with `lwz r1,0(r1)` stay inside each function that uses them.

</details>

---

Return to [Getting started](getting-started.md).
