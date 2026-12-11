# GSM A5 Cipher Demos — A5/1, A5/2, A5/3, ECSD & GEA3

Pure-Python implementations of the GSM/GPRS stream ciphers **A5/1,
A5/2, A5/3 (GSM & ECSD)** and **GEA3**, built directly from the 3GPP
specifications. No third-party dependencies — Python 3.10+ standard
library only.

The implementations were written because the originally supplied demo
depended on external backends (`libosmocore` for A5/1/A5/2 and a
nonexistent `CryptoMobile.A5` module for A5/3) that are not available
in practice: upstream pycrate/CryptoMobile do not provide A5/3 or GEA3.

## Algorithms

| Mode | Core | Key (Kc) | Frame input | Output |
|---|---|---|---|---|
| A5/1 | 3 LFSRs (19/22/23 bits), majority clocking | 64-bit | 22-bit COUNT | 2 × 114-bit bursts (DL/UL) |
| A5/2 | 3 LFSRs + R4 (17 bits) | 64-bit | 22-bit COUNT | 2 × 114-bit bursts (DL/UL) |
| A5/3 (GSM) | KASUMI/KGCORE, CA=`0x0F`, CL=228 | 64/80/128-bit | 22-bit COUNT | BLOCK1/BLOCK2, 114 bits each |
| A5/3 (ECSD) | KASUMI/KGCORE, CA=`0xF0`, CL=696 | 64/80/128-bit | 22-bit COUNT | BLOCK1/BLOCK2, 348 bits each |
| GEA3 (GPRS) | KASUMI/KGCORE, CA=`0xFF`, CL=8·M | 64/80/128-bit | 32-bit INPUT + DIRECTION | M octets |

Kc shorter than 128 bits is cyclically repeated to fill the 128-bit
KGCORE key CK, per TS 55.216 (e.g. 64-bit Kc → CK = Kc‖Kc).

## Quick start

```bash
git clone https://github.com/daedalus/a5-gsm-demos.git
cd a5-gsm-demos

python3 demo_src/a5_demo.py                                    # A5/1 default
python3 demo_src/a5_demo.py --algorithm A5/2 --message "Hello GSM" \
    --key 0123456789ABCDEF --frame 191624
python3 demo_src/a5_demo.py --algorithm A5/3 --message "Hello GSM" \
    --key 2BD6459F82C5BC00 --frame 2421263
python3 demo_src/a5_demo.py --algorithm ECSD --message "ECSD test" \
    --key 2BD6459F82C5BC00 --frame 2421263
python3 demo_src/a5_demo.py --algorithm GEA3 --message "GEA3 test" \
    --key 2BD6459F82C5BC00 --frame 1361375759 --direction uplink
```

Message limits: ≤14 bytes for GSM 114-bit bursts, ≤43 bytes for ECSD,
any length for GEA3. `--frame` is the 22-bit COUNT for A5/1/2/3/ECSD
and the 32-bit INPUT for GEA3; `CryptoMobile.A5.a5_fn_to_count(fn)`
converts a TDMA frame number to COUNT.

## Library usage

```python
from CryptoMobile.A5 import a5_1, a5_2, a5_3_gsm, a5_3_ecsd, gea3, kgcore

kc = bytes.fromhex("2BD6459F82C5BC00")

block1, block2 = a5_3_gsm(kc, 0x24F20F)     # 15 bytes each, 114 bits left-aligned
dl, ul = a5_1(bytes.fromhex("0123456789ABCDEF"), 0x02EC88)
stream = gea3(kc, 0x5124F20F, direction=1, m_octets=51)  # 51 bytes
```

Keystream blocks that are not a whole number of bytes (114/348 bits)
are returned left-aligned in whole bytes with zero padding in the
least significant bits, matching the presentation in TS 55.217.

## Verification

```bash
python3 test_our_impl.py
```

Checks this implementation against **all 15 test sets in
`implementorstestdata.pdf` (3GPP TS 55.217)** — A5/3-GSM, A5/3-ECSD
and GEA3 at KLEN 64/80/128 — including every printed intermediate
(Initial A, modified key, Modified A, and all 110 feedback KASUMI
rows), parsed directly from the PDF. A5/1/A5/2 are additionally
checked against libosmocore's published `tests/a5` vectors.
See `IMPLEMENTATION_RESULTS.txt` for a captured passing run.

`test_pdf_vectors.py` is an earlier independent cross-check harness
(KGCORE on top of two separate KASUMI backends, including the
reference-C `pykasumi` when available); it is retained for reference
and is not needed by the implementation.

## Repository layout

| Path | Contents |
|---|---|
| `CryptoMobile/A5.py` | KASUMI, KGCORE, A5/1, A5/2, A5/3-GSM/ECSD, GEA3 |
| `CryptoMobile/kasumi_tables.py` | KASUMI S7/S9 tables (TS 35.202 constants) |
| `demo_src/a5_demo.py` | CLI encrypt/decrypt demo (XOR with keystream) |
| `test_our_impl.py` | Verifies `CryptoMobile.A5` against TS 55.217 + A5/1/2 vectors |
| `test_pdf_vectors.py`, `kasumi_ref.py` | Independent cross-check harness and reference KASUMI |
| `implementorstestdata.pdf` | 3GPP TS 55.217 V6.1.0 test data |
| `a5_gsm_demos.zip` | Original supplied demo package |
| `IMPLEMENTATION_RESULTS.txt`, `test_results.txt` | Captured verification runs |

## Security warning

Educational material only. A5/1 and A5/2 are broken, A5/3/GEA3 are
legacy algorithms, and this harness models a single burst — not GSM
TDMA framing, channel coding or interleaving. Never reuse a
key/frame/direction triple, and do not use these ciphers to protect
new data.

## References

- 3GPP TS 55.216 — A5/3 and GEA3 specifications (KGCORE)
- 3GPP TS 55.217 — Implementors' test data (bundled as PDF)
- 3GPP TS 35.202 — KASUMI block cipher specification
- Briceno, Goldberg & Wagner, *"A pedagogical implementation of the
  GSM A5/1 and A5/2 voice privacy encryption algorithms"*
- libosmocore `tests/a5` (A5/1/A5/2 published test vectors)
