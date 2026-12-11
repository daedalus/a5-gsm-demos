"""CryptoMobile (local, self-contained implementation).

Implemented here from the 3GPP specifications because the upstream
CryptoMobile/pycrate packages do not provide the GSM A5/3 or GPRS GEA3
modes (see test_results.txt). Currently provides:

  A5   -- KASUMI (TS 35.202) + KGCORE (TS 55.216) + A5/3-GSM/ECSD + GEA3,
          plus LFSR-based A5/1 and A5/2 (a5_1 / a5_2)
"""
