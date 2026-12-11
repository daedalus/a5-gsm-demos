#!/usr/bin/env python3
"""Verify our own CryptoMobile.A5 implementation against TS 55.217.

Reuses the PDF parser from test_pdf_vectors.py, but exercises only the
public API of CryptoMobile/A5.py (Kasumi/KGCORE via wrappers a5_3_gsm,
a5_3_ecsd, gea3, expand_ck, A5_3 shim) -- no reference backend involved.
Exit 0 iff all 15 sets incl. intermediates pass.
"""
import sys

from CryptoMobile.A5 import A5_3, a5_3_ecsd, a5_3_gsm, expand_ck, gea3, kgcore
from test_pdf_vectors import parse_pdf

SETS = parse_pdf()
assert len(SETS) == 15, len(SETS)

fails = []
def chk(label, got, want):
    if got != want:
        fails.append(f"{label}: got {got} want {want}")

for ts in SETS:
    sec, s = ts["section"], ts["set"]
    kc = bytes.fromhex(ts["kc"])
    tag = f"sec{sec} set{s} KLEN={ts['klen']}"
    chk(f"{tag} CK", expand_ck(kc).hex().upper(), ts["key"].upper())
    # KGCORE intermediates via parsed KGC inputs
    cc = int(ts["count"], 16) if "count" in ts else int(ts["input"], 16)
    cd = int(ts.get("direction", 0))
    co, tr = kgcore(ca=int(ts["ca"], 16), cb=int(ts["cb"]), cc=cc, cd=cd,
                    ck=expand_ck(kc), cl=int(ts["cl"]), trace=True)
    chk(f"{tag} InitialA", f"{tr['initial_a']:016X}", ts["initial_a"].upper())
    chk(f"{tag} KeyUsed", tr["modified_key"].hex().upper(), ts["key_used"].upper())
    chk(f"{tag} ModifiedA", f"{tr['modified_a']:016X}", ts["modified_a"].upper())
    chk(f"{tag} rows", len(tr["blocks"]), len(ts["rows"]))
    for (n, ih, kh), ti, to in zip(ts["rows"], tr["inputs"], tr["blocks"]):
        chk(f"{tag} row{n}.in", f"{ti:016X}", ih.upper())
        chk(f"{tag} row{n}.ks", f"{to:016X}", kh.upper())
    # Public wrappers
    if sec == 3:
        b1, b2 = a5_3_gsm(kc, int(ts["count"], 16))
        chk(f"{tag} BLOCK1", b1.hex().upper(), ts["block1"].upper())
        chk(f"{tag} BLOCK2", b2.hex().upper(), ts["block2"].upper())
        chk(f"{tag} A5_3(dir0)", A5_3(kc, int(ts["count"], 16), 0).hex().upper(), ts["block1"].upper())
        chk(f"{tag} A5_3(dir1)", A5_3(kc, int(ts["count"], 16), 1).hex().upper(), ts["block2"].upper())
    elif sec == 4:
        b1, b2 = a5_3_ecsd(kc, int(ts["count"], 16))
        chk(f"{tag} BLOCK1", b1.hex().upper(), ts["block1"].upper())
        chk(f"{tag} BLOCK2", b2.hex().upper(), ts["block2"].upper())
    else:
        out = gea3(kc, int(ts["input"], 16), cd, 51)
        chk(f"{tag} OUTPUT", out.hex().upper(), ts["output"].upper())
    print(f"{'PASS' if not [f for f in fails if f.startswith(tag)] else 'FAIL'}  {tag}")

# A5/1 + A5/2 vs libosmocore tests/a5 vectors (key 0123456789abcdef,
# FN=123456 -> COUNT 0x2EC88; packed-byte bursts from a5_test.c/.ok)
from CryptoMobile.A5 import a5_1, a5_2, a5_fn_to_count
chk("FN->COUNT", a5_fn_to_count(123456), 0x2EC88)
_lk, _lc = bytes.fromhex("0123456789abcdef"), a5_fn_to_count(123456)
chk("A5/1 DL", a5_1(_lk, _lc)[0].hex().upper(), "CBA25576175D3B1C7B2F29A8C1B600")
chk("A5/1 UL", a5_1(_lk, _lc)[1].hex().upper(), "D9035E0F2AEC139A05D4A87BB16480")
chk("A5/2 DL", a5_2(_lk, _lc)[0].hex().upper(), "459C88C382B7FFB398D2F96E0F1480")
chk("A5/2 UL", a5_2(_lk, _lc)[1].hex().upper(), "F03AACDEE35B5E6580BAABC0592640")
print("PASS  A5/1/A5/2 libosmocore vectors" if not [f for f in fails if f.startswith("A5/")] else "FAIL  A5/1/A5/2")

# Input validation
for label, fn in [
    ("short Kc", lambda: a5_3_gsm(b"\x00" * 7, 0)),
    ("long Kc", lambda: a5_3_gsm(b"\x00" * 17, 0)),
    ("COUNT>=2^22", lambda: a5_3_gsm(b"\x00" * 8, 1 << 22)),
    ("GEA3 bad direction", lambda: gea3(b"\x00" * 8, 0, 2)),
    ("GEA3 INPUT>=2^32", lambda: gea3(b"\x00" * 8, 1 << 32, 0)),
]:
    try:
        fn(); fails.append(f"{label}: no error raised")
    except ValueError:
        pass

print()
if fails:
    print(f"FAIL ({len(fails)} checks):")
    for f in fails[:20]: print(" ", f)
    sys.exit(1)
print("ALL PASS: CryptoMobile/A5 (our implementation) matches TS 55.217, all 15 sets")
