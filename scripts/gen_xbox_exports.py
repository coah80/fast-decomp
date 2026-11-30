import re
import sys
from pathlib import Path

pattern = re.compile(r"XE_EXPORT\((\w+),\s*0x([0-9A-Fa-f]+),\s*(\w+),\s*k(\w+)\)")
kinds = {"Function": "f", "Variable": "v"}
rows = []
for path in sys.argv[1:-1]:
    for module, ordinal, name, kind in pattern.findall(Path(path).read_text()):
        rows.append(f"{module}\t{int(ordinal, 16)}\t{name}\t{kinds[kind]}")
Path(sys.argv[-1]).write_text("\n".join(rows) + "\n")
