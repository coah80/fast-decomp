import re
import sys

lookup = open(sys.argv[1]).read()
table = open(sys.argv[2]).read()
out_path = sys.argv[3]

forms = {}
for name, form in re.findall(r'INSTRUCTION\(0x[0-9a-f]+, "(\w+)"\s*, (k\w+)\s*, k\w+,', table):
    forms[name] = form


def camel(name):
    return "".join(p.capitalize() for p in name.split("_"))


FORM_NAMES = {
    "kVA": "Va",
    "kVC": "Vc",
    "kVX": "Vx",
    "kVX128": "Vx128",
    "kVX128_1": "Vx128Mem",
    "kVX128_2": "Vx128Perm",
    "kVX128_3": "Vx128Imm",
    "kVX128_4": "Vx128Rot",
    "kVX128_5": "Vx128Shift",
    "kVX128_P": "Vx128Swizzle",
    "kVX128_R": "Vx128Rc",
    "kX": "X",
}


def bits_expr(a, b):
    width = b - a + 1
    shift = 31 - b
    inner = "w" if shift == 0 else f"(w >> {shift})"
    return f"({inner} & {(1 << width) - 1:#x})"


def case_block(op):
    start = lookup.index(f"  case {op}:\n")
    end = lookup.index("\n  case ", start + 5)
    return lookup[start:end]


def switches(block):
    result = []
    for m in re.finditer(r"switch \((.*?)\) \{(.*?)\n    \}", block, re.S):
        key = m.group(1)
        parts = re.findall(r"\(ExtractBits\(code, (\d+), (\d+)\) << (\d+)\)", key)
        terms = [bits_expr(int(a), int(b)) if int(s) == 0 else f"({bits_expr(int(a), int(b))} << {s})" for a, b, s in parts]
        expr = " | ".join(terms)
        if len(terms) == 1 and expr.startswith("(") and expr.endswith(")"):
            expr = expr[1:-1]
        cases = re.findall(r"case (0b[01]+): PPC_DECODER_HIT\((\w+)\);", m.group(2))
        result.append((expr, cases))
    return result


ops = []
seen = set()
decode_arms = []
for op in (4, 5, 6):
    arms = []
    for expr, cases in switches(case_block(op)):
        for _, name in cases:
            if name not in seen:
                seen.add(name)
                ops.append(name)
        if len(cases) == 1:
            value, name = cases[0]
            lines = [f"        if {expr} == {int(value, 2):#x} {{", f"            return Some(Vop::{camel(name)});", "        }"]
        else:
            lines = [f"        match {expr} {{"]
            for value, name in cases:
                lines.append(f"            {int(value, 2):#x} => return Some(Vop::{camel(name)}),")
            lines.append("            _ => {}")
            lines.append("        }")
        arms.append("\n".join(lines))
    decode_arms.append((op, arms))

b31 = case_block(31)
x31 = []
for value, name in re.findall(r"case (0b[01]+): PPC_DECODER_HIT\((\w+)\);", b31):
    if re.match(r"(lv|stv)", name) and name not in seen:
        seen.add(name)
        ops.append(name)
        x31.append((int(value, 2), name))

form_names = sorted({forms[n] for n in ops})

o = []
o.append("#[derive(Clone, Copy, PartialEq, Eq, Debug)]")
o.append("pub enum Vop {")
for n in ops:
    o.append(f"    {camel(n)},")
o.append("}")
o.append("")
o.append("#[derive(Clone, Copy, PartialEq, Eq, Debug)]")
o.append("pub enum Form {")
for f in form_names:
    o.append(f"    {FORM_NAMES[f]},")
o.append("}")
o.append("")
o.append(f"pub const ALL: [Vop; {len(ops)}] = [")
for n in ops:
    o.append(f"    Vop::{camel(n)},")
o.append("];")
o.append("")
o.append("impl Vop {")
o.append("    pub fn name(self) -> &'static str {")
o.append("        match self {")
for n in ops:
    o.append(f'            Vop::{camel(n)} => "{n}",')
o.append("        }")
o.append("    }")
o.append("")
o.append("    pub fn form(self) -> Form {")
o.append("        match self {")
for n in ops:
    o.append(f"            Vop::{camel(n)} => Form::{FORM_NAMES[forms[n]]},")
o.append("        }")
o.append("    }")
o.append("}")
o.append("")
o.append("pub fn decode(w: u32) -> Option<Vop> {")
o.append("    match w >> 26 {")
for op, arms in decode_arms:
    o.append(f"        {op} => {{")
    for a in arms:
        o.append("\n".join("    " + line for line in a.split("\n")))
    o.append("            None")
    o.append("        }")
o.append("        31 => match (w >> 1) & 0x3ff {")
for value, name in x31:
    o.append(f"            {value} => Some(Vop::{camel(name)}),")
o.append("            _ => None,")
o.append("        },")
o.append("        _ => None,")
o.append("    }")
o.append("}")
open(out_path, "w").write("\n".join(o) + "\n")
print(len(ops), "ops,", len(x31), "in opcode 31,", form_names)
