# RsaXploit

[![CI](https://github.com/Shoaib-Bin-Rashid/RsaXploit/actions/workflows/ci.yml/badge.svg)](https://github.com/Shoaib-Bin-Rashid/RsaXploit/actions/workflows/ci.yml)

An automated RSA cryptanalysis tool for CTF challenges and security research.
Give it a public key (and optionally a ciphertext) and it runs a set of
classic RSA attacks in priority order, stopping at the first that recovers the
factors or the plaintext.

**Developed by Shoaib Bin Rashid (R3D_XplOiT)**

## Attacks

Each attack targets a specific RSA weakness. The ones marked ✅ are verified
by the offline pytest suite (`tests/test_attacks.py`) against tiny keys built
in the test, including a negative case where the attack must not succeed.

| Attack | Weakness it exploits | Tested |
|--------|----------------------|--------|
| Small root | `m^e < n` with low `e` (integer `e`-th root) | ✅ |
| Håstad's broadcast | Same low `e`, several moduli (CRT + root) | ✅ |
| Common modulus (Bézout) | Same `n`, two coprime exponents | ✅ |
| Shared prime (GCD) | Two moduli sharing a prime factor | ✅ |
| Wiener | Small private exponent `d` | ✅ |
| Fermat | Primes close together (`p ≈ q`) | ✅ |
| Trial division | A small prime factor | ✅ |
| Pollard p−1 | A prime with smooth `p−1` | ✅ |
| Pollard rho | Small composite modulus | ✅ |
| Known sum | `p + q` supplied as side information | ✅ |
| Coppersmith / stereotyped message | Partially known plaintext, low `e` | — |
| Polynomial guess | `p`, `q` from a bounded polynomial in a secret | — |
| FactorDB | Modulus already factored in the public FactorDB (needs network) | — |

## Input parsing

RsaXploit accepts keys and ciphertexts from several sources:

- PEM public-key files (`--publickey`)
- Numbers on the command line (`-n`, `-e`, `--decrypt`, `-x`) in decimal,
  hex (`0x`), binary (`0b`), octal (`0o`) or base64
- A free-form input file (positional argument) containing key/value pairs,
  JSON, or numbered variables (`n1`, `e1`, `c1`, …), with `#`, `//` and
  `/* */` comments and a range of separators

## Installation

```bash
git clone https://github.com/Shoaib-Bin-Rashid/RsaXploit.git
cd RsaXploit
pip install -r requirements.txt
python3 rsaxploit.py --help
```

- **Required:** `pycryptodome`.
- **Optional:** `gmpy2` (faster big-integer arithmetic; the tool falls back to
  pure-Python integer routines without it) and `factordb-pycli` (enables the
  FactorDB attack). Requires Python 3.10+.

## Usage

```bash
# Modulus, exponent and ciphertext on the command line
python3 rsaxploit.py -n 143 -e 3 --decrypt 123

# Multiple keys / ciphers
python3 rsaxploit.py -n "123,456" -e "3,5" --decrypt "111,222"

# Restrict to specific attacks
python3 rsaxploit.py -n 143 -e 3 --decrypt 123 --attack "small_root,trial_division"

# Stop when the plaintext matches a flag format
python3 rsaxploit.py -n N -e E --decrypt C --flag-format "FLAG\{.*?\}"

# From a PEM public key
python3 rsaxploit.py --publickey pubkey.pem --decrypt <ciphertext>

# From a challenge file
python3 rsaxploit.py challenge.txt
```

Known-sum example (supply `p + q` with `-x` or an `x = ...` line in the file):

```bash
python3 rsaxploit.py -n N -e E --decrypt C -x <p_plus_q> --attack known_sum
```

## Testing

There are two test entry points, both offline:

```bash
# Python unit tests for attack correctness (used by CI)
pip install pytest
python -m pytest tests/ -v

# End-to-end CLI smoke test
./test.sh
```

`tests/test_attacks.py` generates small RSA instances in-process and asserts
each attack recovers the correct plaintext or factors, plus negative cases
where an attack must report failure. `test.sh` exercises the command-line
interface, file parsing, and PEM loading. CI runs the pytest suite on Python
3.10–3.12 for every push and pull request.

## Limits

- **gmpy2 is optional.** Without it, large-integer roots and factoring use
  pure-Python routines, which are correct but slower.
- **Factoring attacks are bounded.** Trial division, Pollard rho and Pollard
  p−1 only succeed within their size/smoothness limits; they are not general
  factorers for secure moduli.
- **Coppersmith and polynomial-guess are heuristic** and specialised to
  particular challenge shapes; they are not covered by the correctness tests.
- **FactorDB needs network access** and only helps when the modulus is already
  in the public database. It is excluded from the offline test suite.
- This tool recovers keys for **analysis**; it does not break correctly
  generated RSA.

## Architecture

- A base `Attack` class with a common `can_run` / `run` interface.
- A priority system so cheap attacks run first.
- A threading layer that keeps the progress display responsive and handles
  Ctrl+C.
- A flexible input parser for PEM, JSON, and key/value files.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Please add or update tests in `tests/`
and keep `python -m pytest tests/` green.

## License

MIT License — see [LICENSE](LICENSE).

## Authorised use

For CTF practice, cryptography education, and authorised security research
only. You are responsible for complying with applicable laws; do not use it
against systems or data you are not permitted to analyse.

## Contact

**Shoaib Bin Rashid (R3D_XplOiT)**

- LinkedIn: [Shoaib Bin Rashid](https://www.linkedin.com/in/shoaib-bin-rashid/)
- Email: [shoaibbinrashid11@gmail.com](mailto:shoaibbinrashid11@gmail.com)
- GitHub: [Shoaib-Bin-Rashid](https://github.com/Shoaib-Bin-Rashid)
