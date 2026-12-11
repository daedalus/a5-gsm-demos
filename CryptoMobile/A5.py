"""A5/1, A5/2, A5/3 (GSM/ECSD) and GEA3 (GPRS) -- our own implementation.

Built directly from the normative specifications:

  * KASUMI block cipher ....... 3GPP TS 35.202 (64-bit block, 128-bit key,
                                  8-round generalised Feistel; S7/S9 tables
                                  in kasumi_tables.py)
  * KGCORE core function ...... 3GPP TS 55.216 section 3
  * A5/3 for GSM / ECSD ....... TS 55.216 sections 4 / 5
  * GEA3 for GPRS ............. TS 55.216 section 6

Verified bit-exactly (including every Init/feedback intermediate printed
in the spec) against the implementors' test data in TS 55.217; see
../test_our_impl.py and ../test_results.txt.

Conventions: integers are big-endian (MSB first), matching the specs'
bit numbering. Keystream blocks that are not a whole number of bytes
(114-bit GSM, 348-bit ECSD) are returned left-aligned in whole bytes
with zero padding in the least significant bits, exactly as printed
in TS 55.217.
"""
from __future__ import annotations

from .kasumi_tables import S7, S9

__all__ = [
    "Kasumi", "kasumi_encrypt", "kgcore",
    "expand_ck", "a5_3_gsm", "a5_3_ecsd", "gea3", "A5_3",
    "a5_1", "a5_2", "a5_fn_to_count",
]

_MASK16 = 0xFFFF


def _rol16(x: int, n: int) -> int:
    """Rotate a 16-bit word left by n (1 <= n <= 15)."""
    return ((x << n) & _MASK16) | (x >> (16 - n))


def _w(n: int) -> int:
    """1-based word index modulo 8: _w(1..8)=1..8, _w(9)=1, ..."""
    return (n - 1) % 8 + 1


# --------------------------------------------------------------------------
# KASUMI (TS 35.202). Encryption only: KGCORE never decrypts.
# --------------------------------------------------------------------------
def _fi(x: int, rk: int) -> int:
    """FI function: 16-bit input, 16-bit round key -> 16-bit output.

    Two S9/S7 substitution layers; the 9/7-bit halves swap roles, so the
    7-bit result ends up in the high half and the 9-bit result below it.
    """
    u, v = x >> 7, x & 0x7F            # 9-bit / 7-bit halves
    k_hi, k_lo = rk >> 9, rk & 0x1FF   # 7-bit / 9-bit round-key halves
    t = S9[u] ^ v
    u2 = t ^ k_lo
    v2 = S7[v] ^ (t & 0x7F) ^ k_hi
    t2 = S9[u2] ^ v2
    return ((S7[v2] ^ (t2 & 0x7F)) << 9) | t2


def _fo(x: int, ko, ki) -> int:
    """FO function: three FI layers with KO/KI round keys (32-bit)."""
    l, r = x >> 16, x & _MASK16
    o_l = r
    o_r = _fi(l ^ ko[0], ki[0]) ^ r
    mid_r = _fi(o_l ^ ko[1], ki[1]) ^ o_r
    o_l = mid_r
    o_r = _fi(o_r ^ ko[2], ki[2]) ^ mid_r
    return (o_l << 16) | o_r


def _fl(x: int, kl1: int, kl2: int) -> int:
    """FL function: linear mixing layers (32-bit)."""
    l, r = x >> 16, x & _MASK16
    r ^= _rol16(l & kl1, 1)
    l ^= _rol16(r | kl2, 1)
    return (l << 16) | r


class Kasumi:
    """KASUMI block cipher with a fixed 128-bit key (encrypt only)."""

    _C = 0x0123456789ABCDEFFEDCBA9876543210  # key-schedule constant

    def __init__(self, key: bytes):
        if len(key) != 16:
            raise ValueError("KASUMI requires a 16-byte (128-bit) key")
        words = [0] + [(int.from_bytes(key[i:i + 2], "big")) for i in range(0, 16, 2)]
        prime = int.from_bytes(key, "big") ^ self._C
        words_p = [0] + [(prime >> (16 * (8 - i))) & _MASK16 for i in range(1, 9)]
        # Per-round subkeys, index 0..7 == spec rounds 1..8 (TS 35.202 §5.2).
        self._rounds = []
        for r in range(1, 9):
            self._rounds.append((
                _rol16(words[_w(r)], 1),                    # KL1
                words_p[_w(r + 2)],                         # KL2
                (_rol16(words[_w(r + 1)], 5),               # KO1
                 _rol16(words[_w(r + 5)], 8),               # KO2
                 _rol16(words[_w(r + 6)], 13)),             # KO3
                (words_p[_w(r + 4)],                        # KI1
                 words_p[_w(r + 3)],                        # KI2
                 words_p[_w(r + 7)]),                       # KI3
            ))

    def _f(self, x: int, i: int) -> int:
        """Round function f_i: odd rounds FL then FO, even rounds FO then FL."""
        kl1, kl2, ko, ki = self._rounds[i]
        if i % 2 == 0:
            return _fo(_fl(x, kl1, kl2), ko, ki)
        return _fl(_fo(x, ko, ki), kl1, kl2)

    def encrypt_block_int(self, block: int) -> int:
        if not 0 <= block < (1 << 64):
            raise ValueError("KASUMI block must be 64 bits")
        l, r = block >> 32, block & 0xFFFFFFFF
        for i in range(8):
            l, r = (r ^ self._f(l, i)), l
        return (l << 32) | r

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("KASUMI block must be 8 bytes")
        return self.encrypt_block_int(int.from_bytes(block, "big")).to_bytes(8, "big")


def kasumi_encrypt(key: bytes, block: bytes) -> bytes:
    """One-shot KASUMI encryption (128-bit key, 64-bit block)."""
    return Kasumi(key).encrypt_block(block)


# --------------------------------------------------------------------------
# KGCORE (TS 55.216 section 3)
# --------------------------------------------------------------------------
def kgcore(ca: int = 0, cb: int = 0, cc: int = 0, cd: int = 0, ce: int = 0,
           ck: bytes = b"\x00" * 16, cl: int = 64, trace: bool = False):
    """Core keystream generator.

    ca: 8 bits, cb: 5 bits, cc: 32 bits, cd: 1 bit, ce: 16 bits,
    ck: 128-bit key (16 bytes), cl: number of output bits (>= 1).

    Returns the CL-bit output as an integer (MSB first). With
    trace=True, returns (output, dict) whose dict exposes the spec's
    printed intermediates: initial_a, modified_key, modified_a and the
    per-block KASUMI inputs/outputs ('inputs'/'blocks').
    """
    if not (0 <= ca < (1 << 8) and 0 <= cb < (1 << 5) and 0 <= cc < (1 << 32)
            and cd in (0, 1) and 0 <= ce < (1 << 16)):
        raise ValueError("KGCORE input out of range")
    if len(ck) != 16:
        raise ValueError("KGCORE CK must be 16 bytes (128 bits)")
    if cl < 1:
        raise ValueError("KGCORE CL must be >= 1")

    # Initialisation (§3.4): A = CC || CB || CD || 00 || CA || CE,
    # then A = KASUMI[A] under CK xor KM (KM = all 0x55 bytes).
    initial_a = (cc << 32) | (cb << 27) | (cd << 26) | (ca << 16) | ce
    modified_key = bytes(b ^ 0x55 for b in ck)
    a = Kasumi(modified_key).encrypt_block_int(initial_a)

    # Keystream generation (§3.5): KSBn = KASUMI[A ^ BLKCNT ^ KSB(n-1)]_CK,
    # BLKCNT = n-1 (0-based here), KSB0 = 0.
    cipher = Kasumi(ck)
    co, prev, inputs, blocks = 0, 0, [], []
    nblocks = (cl + 63) // 64
    for n in range(nblocks):
        inp = a ^ n ^ prev
        out = cipher.encrypt_block_int(inp)
        inputs.append(inp); blocks.append(out); prev = out
        co = (co << 64) | out
    co >>= 64 * nblocks - cl  # discard surplus LSBs of the last block

    if trace:
        return co, {"initial_a": initial_a, "modified_key": modified_key,
                    "modified_a": a, "inputs": inputs, "blocks": blocks}
    return co


def expand_ck(kc: bytes) -> bytes:
    """CK = Kc cyclically repeated to 128 bits (TS 55.216 §4.3/5.3/6.3).

    E.g. 64-bit Kc -> CK = Kc||Kc; 80-bit Kc -> Kc || Kc[:6 bytes].
    """
    if not 8 <= len(kc) <= 16:
        raise ValueError("Kc must be between 8 and 16 bytes (64..128 bits)")
    return (kc * (16 // len(kc) + 1))[:16]


def _padded_bytes(value: int, bits: int) -> bytes:
    """Left-align a `bits`-bit value in whole bytes (TS 55.217 print form)."""
    nbytes = (bits + 7) // 8
    return (value << (8 * nbytes - bits)).to_bytes(nbytes, "big")


def _check_count(count: int) -> None:
    if not 0 <= count < (1 << 22):
        raise ValueError("COUNT must fit in 22 bits")


# --------------------------------------------------------------------------
# A5/3 for GSM (TS 55.216 section 4): CA=00001111, CD=0, CL=228.
# BLOCK1 = CO[0:114], BLOCK2 = CO[114:228] (uplink/downlink bursts).
# --------------------------------------------------------------------------
def a5_3_gsm(kc: bytes, count: int) -> tuple[bytes, bytes]:
    """Returns (BLOCK1, BLOCK2), each 15 bytes (114 bits, left-aligned)."""
    _check_count(count)
    co = kgcore(ca=0x0F, cb=0, cc=count, cd=0, ck=expand_ck(kc), cl=228)
    return _padded_bytes(co >> 114, 114), _padded_bytes(co & ((1 << 114) - 1), 114)


# --------------------------------------------------------------------------
# A5/3 for ECSD (TS 55.216 section 5): CA=11110000, CD=0, CL=696.
# BLOCK1 = CO[0:348], BLOCK2 = CO[348:696].
# --------------------------------------------------------------------------
def a5_3_ecsd(kc: bytes, count: int) -> tuple[bytes, bytes]:
    """Returns (BLOCK1, BLOCK2), each 44 bytes (348 bits, left-aligned)."""
    _check_count(count)
    co = kgcore(ca=0xF0, cb=0, cc=count, cd=0, ck=expand_ck(kc), cl=696)
    return _padded_bytes(co >> 348, 348), _padded_bytes(co & ((1 << 348) - 1), 348)


# --------------------------------------------------------------------------
# GEA3 for GPRS (TS 55.216 section 6): CA=11111111, CB=0, CC=INPUT,
# CD=DIRECTION, CL = 8*M. Output is M octets.
# --------------------------------------------------------------------------
def gea3(kc: bytes, input32: int, direction: int, m_octets: int = 51) -> bytes:
    """Returns the GEA3 keystream: `m_octets` bytes (spec tests use 51)."""
    if not 0 <= input32 < (1 << 32):
        raise ValueError("GEA3 INPUT must fit in 32 bits")
    if direction not in (0, 1):
        raise ValueError("GEA3 DIRECTION must be 0 or 1")
    if m_octets < 1:
        raise ValueError("GEA3 M must be >= 1 octet")
    co = kgcore(ca=0xFF, cb=0, cc=input32, cd=direction,
                ck=expand_ck(kc), cl=8 * m_octets)
    return co.to_bytes(m_octets, "big")


# --------------------------------------------------------------------------
# Backwards-compatible shim with the API the old demo expected:
#   A5_3(kc, frame, direction) -> 15-byte GSM burst keystream
# direction 0 selects BLOCK1, 1 selects BLOCK2 -- it is *not* a KGCORE
# input for GSM (CD is always 0 there). Prefer a5_3_gsm() in new code.
# --------------------------------------------------------------------------
def A5_3(key: bytes, frame: int, direction: int = 0) -> bytes:
    block1, block2 = a5_3_gsm(key, frame)
    return block1 if direction == 0 else block2


# --------------------------------------------------------------------------
# A5/1 and A5/2 (LFSR stream ciphers, GSM 03.20 / Briceno-Goldberg-Wagner).
# Registers are held as integers, MSB = most recent bit. Clocking shifts
# left and inserts the parity (XOR) of the tapped bits as the new LSB.
# COUNT is the 22-bit frame value fed to the cipher (see a5_fn_to_count
# for the TDMA frame-number conversion); keys are the 64-bit Kc bytes
# in network order, loaded LSB-first -- the same convention libosmocore
# uses, verified against its a5_test.c vectors in test_our_impl.py.
# --------------------------------------------------------------------------
_R_LEN = (19, 22, 23, 17)                     # R1, R2, R3, R4 (A5/2 only)
_R_TAPS = (0x072000, 0x300000, 0x700080, 0x010800)
_R_MASK = tuple((1 << n) - 1 for n in _R_LEN)


def _clock_reg(r: int, idx: int) -> int:
    return ((r << 1) & _R_MASK[idx]) | ((r & _R_TAPS[idx]).bit_count() & 1)


def _load_bits(regs: list[int], bits) -> None:
    """Force-clock every register, XORing each input bit into every LSB."""
    for b in bits:
        for i in range(len(regs)):
            regs[i] = _clock_reg(regs[i], i)
        for i in range(len(regs)):
            regs[i] ^= b


def _key_count_bits(key8: bytes, count: int):
    _check_count(count)
    k = int.from_bytes(key8, "big")
    yield from ((k >> i) & 1 for i in range(64))
    yield from ((count >> i) & 1 for i in range(22))


def _majority(*bits: int) -> int:
    return 1 if sum(bits) >= 2 else 0


def _pack_bits(bits) -> bytes:
    v = 0
    for b in bits:
        v = (v << 1) | b
    return _padded_bytes(v, len(bits))


def a5_fn_to_count(fn: int) -> int:
    """TDMA frame number FN -> 22-bit COUNT ((T1<<11)|(T3<<5)|T2)."""
    if fn < 0:
        raise ValueError("frame number must be >= 0")
    t1, t2, t3 = fn // (26 * 51), fn % 26, fn % 51
    return (t1 << 11) | (t3 << 5) | t2


def a5_1(key: bytes, count: int) -> tuple[bytes, bytes]:
    """A5/1 keystream for 64-bit Kc and 22-bit COUNT.

    Returns (downlink, uplink), each 15 bytes (114 bits, left-aligned):
    the first 114 output bits are downlink, the next 114 uplink.
    """
    if len(key) != 8:
        raise ValueError("A5/1 requires an 8-byte (64-bit) Kc")
    regs = [0, 0, 0]
    _load_bits(regs, _key_count_bits(key, count))
    clkbit = (8, 10, 10)  # clocking-bit positions in R1/R2/R3

    def clock(maj_force=False):
        cb = [(regs[i] >> clkbit[i]) & 1 for i in range(3)]
        maj = _majority(*cb)
        for i in range(3):
            if maj_force or maj == cb[i]:
                regs[i] = _clock_reg(regs[i], i)

    for _ in range(100):
        clock()
    bursts = []
    for _ in range(2):
        out = []
        for _ in range(114):
            clock()
            out.append(((regs[0] >> 18) & 1) ^ ((regs[1] >> 21) & 1) ^ ((regs[2] >> 22) & 1))
        bursts.append(_pack_bits(out))
    return bursts[0], bursts[1]


def a5_2(key: bytes, count: int) -> tuple[bytes, bytes]:
    """A5/2 keystream for 64-bit Kc and 22-bit COUNT (adds R4, 17 bits).

    R4 is clocked unconditionally; its bits 10/3/7 majority-clock
    R1/R2/R3. After loading, R1..R4 have bits 15/16/18/10 forced to 1
    and 99 mixing clocks are applied. Returns (downlink, uplink),
    each 15 bytes (114 bits, left-aligned).
    """
    if len(key) != 8:
        raise ValueError("A5/2 requires an 8-byte (64-bit) Kc")
    regs = [0, 0, 0, 0]
    _load_bits(regs, _key_count_bits(key, count))
    regs[0] |= 1 << 15
    regs[1] |= 1 << 16
    regs[2] |= 1 << 18
    regs[3] |= 1 << 10
    r4clk = (10, 3, 7)  # R4 clocking-bit positions for R1/R2/R3

    def clock():
        cb = [(regs[3] >> r4clk[i]) & 1 for i in range(3)]
        maj = _majority(*cb)
        for i in range(3):
            if maj == cb[i]:
                regs[i] = _clock_reg(regs[i], i)
        regs[3] = _clock_reg(regs[3], 3)

    def bit(r: int, pos: int, invert: bool = False) -> int:
        b = (r >> pos) & 1
        return (b ^ 1) if invert else b

    def output() -> int:
        return (((regs[0] >> 18) & 1) ^ ((regs[1] >> 21) & 1) ^ ((regs[2] >> 22) & 1)
                ^ _majority(bit(regs[0], 15), bit(regs[0], 14, True), bit(regs[0], 12))
                ^ _majority(bit(regs[1], 16, True), bit(regs[1], 13), bit(regs[1], 9))
                ^ _majority(bit(regs[2], 18), bit(regs[2], 16), bit(regs[2], 13, True)))

    for _ in range(99):
        clock()
    bursts = []
    for _ in range(2):
        out = []
        for _ in range(114):
            clock()
            out.append(output())
        bursts.append(_pack_bits(out))
    return bursts[0], bursts[1]
