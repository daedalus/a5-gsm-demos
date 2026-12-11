#!/usr/bin/env python3
"""
Test a5_demo.py (from a5_gsm_demos.zip) against implementorstestdata.pdf
(3GPP TS 55.217 V6.1.0, Document 2: Implementors' Test Data).

The PDF contains 15 test sets: A5/3-GSM (sec.3), A5/3-ECSD (sec.4),
GEA3-GPRS (sec.5), each with KLEN=64/80/128-bit Kc variants, the full
KGCORE input mapping, Init intermediates (Initial A / Key used /
Modified A) and every feedback KASUMI row.

This harness:
 1. parses the PDF text (pdftotext -layout) - no transcribed constants;
 2. implements KGCORE per TS 55.216 sec.3 on top of KASUMI (TS 35.202),
    with two independent KASUMI backends when available:
      - pure-Python (kasumi_ref.py, vendored in this directory)
      - CryptoMobile's reference-C pykasumi, if built/importable
 3. checks, per test set: Kc->CK expansion, CA/CB/CC/CD/CL mapping,
    Initial A, Key used (= CK xor 0x55..), Modified A, every feedback
    row, and the final BLOCK1/BLOCK2 (GSM/ECSD) or OUTPUT (GEA3);
 4. exercises demo_src/a5_demo.py as-is (expected: backend missing),
    then again with a KGCORE-backed CryptoMobile.A5 shim injected,
    to separate demo-harness bugs from the missing-backend problem.
Exit 0 iff all PDF vectors pass on every available KASUMI backend
and the shim-backed demo round-trips correctly.
"""
import glob
import importlib.util
import re
import subprocess
import sys

# ---------------------------------------------------------------- KASUMI backends
for _p in glob.glob("/tmp/opencode/CryptoMobile/build/lib.*"):
    sys.path.insert(0, _p)

class PureKasumi:
    name = "pure-python(kasumi_ref)"
    def __init__(self):
        from kasumi_ref import Kasumi
        self._k, self._cur = Kasumi(), None
    def enc(self, key16, block8):
        if key16 != self._cur:
            self._k.set_key(int.from_bytes(key16, "big")); self._cur = key16
        return self._k.enc(int.from_bytes(block8, "big")).to_bytes(8, "big")

class PyKasumi:
    name = "pykasumi(reference-C)"
    def __init__(self):
        import pykasumi
        self._m = pykasumi; self._cur = None
    def enc(self, key16, block8):
        if key16 != self._cur:
            self._m.kasumi_keyschedule(key16); self._cur = key16
        return self._m.kasumi_kasumi(block8)

def backends():
    out = []
    if importlib.util.find_spec("kasumi_ref"):
        out.append(PureKasumi())
    try:
        out.append(PyKasumi())
    except Exception as e:
        print(f"  [info] pykasumi unavailable ({e}); pure-python only")
    return out

# ---------------------------------------------------------------- KGCORE (TS 55.216 §3)
def kgcore(ca, cb, cc, cd, ck16, cl, kas):
    """Returns (co_int, trace) where co_int holds CL bits, MSB first."""
    assert len(ck16) == 16
    initial_a = (cc << 32) | (cb << 27) | (cd << 26) | (ca << 16)  # CE=0, pad bits25-24=0
    mod_key = bytes(b ^ 0x55 for b in ck16)                        # KM = 0x55...
    a = int.from_bytes(kas.enc(mod_key, initial_a.to_bytes(8, "big")), "big")
    trace = {"initial_a": initial_a, "mod_key": mod_key, "modified_a": a,
             "inputs": [], "blocks": []}
    co, prev = 0, 0
    for n in range((cl + 63) // 64):
        inp = a ^ n ^ prev                                          # A xor BLKCNT xor KSB(n-1)
        out = int.from_bytes(kas.enc(ck16, inp.to_bytes(8, "big")), "big")
        trace["inputs"].append(inp); trace["blocks"].append(out)
        co = (co << 64) | out; prev = out
    co >>= (64 * ((cl + 63) // 64) - cl)                            # discard surplus LSBs
    return co, trace

def expand_ck(kc):
    """CK = Kc cyclically repeated to 128 bits (TS 55.216 §4.3/5.3/6.3)."""
    return (kc * (16 // len(kc) + 1))[:16]

# ---------------------------------------------------------------- PDF parsing
def parse_pdf(path="implementorstestdata.pdf"):
    txt = subprocess.run(["pdftotext", "-layout", path, "-"],
                         capture_output=True, text=True, check=True).stdout
    sets, cur = [], None
    lines = txt.splitlines()
    for i, line in enumerate(lines):
        s = line.strip()
        m = re.match(r"^([345])\.(\d+)\s+Test Set (\d+)$", s)
        if m:
            cur = {"section": int(m.group(1)), "set": int(m.group(3)), "rows": []}
            sets.append(cur); continue
        if cur is None:
            continue
        for field, rx in [
            ("klen", r"\bKLEN\s+(\d+)"), ("kc", r"\bKc\s+0x([0-9A-Fa-f]+)"),
            ("count", r"\bCOUNT\s+0x([0-9A-Fa-f]+)"),
            ("input", r"\bINPUT\s+0x([0-9A-Fa-f]+)"),
            ("direction", r"\bDIRECTION\s+(\d)"),
            ("key", r"^\s*Key\s+0x([0-9A-Fa-f]{32})"),
            ("ca", r"\bCA\s+0x([0-9A-Fa-f]+)"), ("cb", r"^\s*CB\s+(\d)"),
            ("cc", r"\bCC\s+0x([0-9A-Fa-f]+)"), ("cd", r"^\s*CD\s+(\d)"),
            ("cl", r"\bCL\s+(\d+)"),
            ("initial_a", r"Initial A\s+0x([0-9A-Fa-f]+)"),
            ("key_used", r"Key used\s+0x([0-9A-Fa-f]+)"),
            ("modified_a", r"Modified A\s+0x([0-9A-Fa-f]+)"),
        ]:
            mm = re.search(rx, line)
            if mm:
                cur[field] = mm.group(1); break
        mm = re.match(r"^\s*(\d+)\s+0x([0-9A-Fa-f]{16})\s+0x([0-9A-Fa-f]{16})\s*$", line)
        if mm:
            cur["rows"].append((int(mm.group(1)), mm.group(2), mm.group(3)))
        mm = re.match(r"^(BLOCK1|BLOCK2):\s*0x([0-9A-Fa-f]+)$", s)
        if mm:
            cur[mm.group(1).lower()] = mm.group(2)
        if s == "OUTPUT:":
            hexout = re.search(r"0x([0-9A-Fa-f]+)", lines[i + 1]).group(1)
            j = i + 2
            while len(hexout) < 102 and re.fullmatch(r"[0-9A-Fa-f]+", lines[j].strip() or " "):
                hexout += lines[j].strip(); j += 1
            cur["output"] = hexout
    return sets

def expected_int(hexstr, cl):
    """PDF pads final block with zero bits in LSBs to a byte boundary."""
    return int(hexstr, 16) >> (4 * len(hexstr) - cl)

# ---------------------------------------------------------------- one test set
ALGO = {3: ("A5/3-GSM", 0x0F, 228, 114), 4: ("A5/3-ECSD", 0xF0, 696, 348),
        5: ("GEA3", 0xFF, 408, 408)}

def check_set(ts, kas):
    name, ca, cl, half = ALGO[ts["section"]]
    kc = bytes.fromhex(ts["kc"]); ck = expand_ck(kc)
    cc = int(ts["count"], 16) if "count" in ts else int(ts["input"], 16)
    cd = int(ts.get("direction", 0))
    errs = []
    def chk(label, got, want):
        if got != want: errs.append(f"{label}: got {got} want {want}")
    chk("KLEN", len(kc) * 8, int(ts["klen"]))
    chk("CK-expand", ck.hex(), ts["key"].lower())
    chk("CA", ca, int(ts["ca"], 16)); chk("CB", 0, int(ts["cb"]))
    chk("CC", cc, int(ts["cc"], 16)); chk("CD", cd, int(ts["cd"]))
    chk("CL", cl, int(ts["cl"]))
    co, tr = kgcore(ca, 0, cc, cd, ck, cl, kas)
    chk("InitialA", f"{tr['initial_a']:016X}", ts["initial_a"].upper())
    chk("KeyUsed", tr["mod_key"].hex().upper(), ts["key_used"].upper())
    chk("ModifiedA", f"{tr['modified_a']:016X}", ts["modified_a"].upper())
    chk("rowcount", len(tr["blocks"]), len(ts["rows"]))
    for (n, inp_hex, ks_hex), tin, tout in zip(ts["rows"], tr["inputs"], tr["blocks"]):
        chk(f"row{n}.input", f"{tin:016X}", inp_hex.upper())
        chk(f"row{n}.keystream", f"{tout:016X}", ks_hex.upper())
    if ts["section"] == 5:
        chk("OUTPUT", f"{co:0{cl//4}X}", ts["output"].upper())
    else:
        b1, b2 = co >> half, co & ((1 << half) - 1)
        chk("BLOCK1", f"{b1:0{(half+3)//4}X}", f"{expected_int(ts['block1'],half):0{(half+3)//4}X}")
        chk("BLOCK2", f"{b2:0{(half+3)//4}X}", f"{expected_int(ts['block2'],half):0{(half+3)//4}X}")
    return name, errs

# ---------------------------------------------------------------- demo test
def test_demo(kas):
    print("\n== demo_src/a5_demo.py ==")
    sys.path.insert(0, "demo_src")
    import a5_demo
    kc = bytes.fromhex("2BD6459F82C5BC00"); frame = 0x24F20F  # GSM set 1
    want_b1 = int("889EEAAF9ED1BA1ABBD8436232E440", 16) >> 6    # 114 bits
    try:
        got = a5_demo.a53_keystream(kc, frame, "downlink")
        ok = int("".join(map(str, got[:114])), 2) == want_b1
        print(f"  [demo as-is] A5/3 downlink -> {'PASS' if ok else 'WRONG BITS'}")
    except Exception as e:
        print(f"  [demo as-is] A5/3 FAILS (no backend): {e}")
    try:
        a5_demo.keystream("A5/1", b"\x00" * 8, 1)
        print("  [demo as-is] A5/1 -> unexpectedly ran (libosmocore present?)")
    except Exception as e:
        print(f"  [demo as-is] A5/1 FAILS: {type(e).__name__}: {e}")
    for label, k in [("80-bit Kc (set 4)", bytes.fromhex("5ACB1D644C0D51204EA5")),
                     ("128-bit Kc (set 5)", bytes.fromhex("D3C5D592327FB11C4035C6680AF8C6D1"))]:
        try:
            a5_demo.a53_keystream(k, frame); print(f"  [demo as-is] {label} -> accepted?!")
        except Exception as e:
            print(f"  [demo as-is] {label} rejected: {e}")
    # Shim: provide the CryptoMobile.A5.A5_3 the demo expects, KGCORE-backed.
    # NOTE semantics: demo passes direction as 3rd arg and (if tuple) indexes it,
    # so dir0=BLOCK1, dir1=BLOCK2 - i.e. in the demo 'direction' picks the block,
    # it is NOT the GEA3 CD bit. GSM KGCORE itself always uses CD=0.
    def a5_3_shim(key, count, direction=0):
        co, _ = kgcore(0x0F, 0, count, 0, expand_ck(key), 228, kas)
        blk = co >> 114 if direction == 0 else co & ((1 << 114) - 1)
        return (blk << 6).to_bytes(15, "big")  # left-align 114 bits in 120; demo keeps first 114
    import types
    cm = types.ModuleType("CryptoMobile"); a5mod = types.ModuleType("CryptoMobile.A5")
    a5mod.A5_3 = a5_3_shim; cm.A5 = a5mod
    sys.modules["CryptoMobile"] = cm; sys.modules["CryptoMobile.A5"] = a5mod
    ok = True
    for dname, want in [("downlink", want_b1)]:
        got = a5_demo.a53_keystream(kc, frame, dname)
        good = int("".join(map(str, got[:114])), 2) == want
        ok &= good
        print(f"  [demo+shim] A5/3 {dname} vs PDF BLOCK1 -> {'PASS' if good else 'FAIL'}")
    pt = b"Hello GSM"  # 9 bytes = 72 bits fits in 114-bit burst
    ct = a5_demo.encrypt("A5/3", pt, kc, frame, "downlink")
    back = a5_demo.decrypt("A5/3", ct, kc, frame, "downlink")
    print(f"  [demo+shim] encrypt/decrypt round-trip -> {'PASS' if back == pt else 'FAIL'}")
    return ok and back == pt

# ---------------------------------------------------------------- main
def main():
    pdf = sys.argv[1] if len(sys.argv) > 1 else "implementorstestdata.pdf"
    sets = parse_pdf(pdf)
    print(f"Parsed {len(sets)} test sets from {pdf}")
    assert len(sets) == 15, f"expected 15 sets, got {len(sets)}"
    all_ok = True
    kas_list = backends()
    for kas in kas_list:
        print(f"\n-- backend: {kas.name} --")
        for ts in sets:
            name, errs = check_set(ts, kas)
            tag = f"§{ts['section']} set{ts['set']} {name} KLEN={ts['klen']}"
            if errs:
                all_ok = False
                print(f"  FAIL {tag}\n       " + "\n       ".join(errs[:6]))
            else:
                print(f"  PASS {tag}")
    demo_ok = test_demo(kas_list[0])
    print(f"\nSUMMARY: PDF vectors {'PASS' if all_ok else 'FAIL'} | "
          f"demo-as-is broken (missing backends, see above) | demo+KGCORE-shim {'PASS' if demo_ok else 'FAIL'}")
    return 0 if (all_ok and demo_ok) else 1

if __name__ == "__main__":
    raise SystemExit(main())
