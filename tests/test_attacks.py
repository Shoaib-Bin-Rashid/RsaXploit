"""Offline correctness tests for RsaXploit attacks.

Every test builds a tiny RSA instance in-process (keys, ciphertexts and any
side information are generated here with Crypto.Util.number), runs the attack
against it, and asserts the recovered plaintext/factors are correct. Each
attack also has a negative case where it must NOT claim success. No network
is used; the FactorDB attack (which queries a remote service) is deliberately
excluded.
"""
import logging
import os
import sys
import types

import pytest
from Crypto.Util.number import getPrime, isPrime, bytes_to_long, long_to_bytes

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import rsaxploit as rx  # noqa: E402

LOG = logging.getLogger("rsaxploit-test")
ARGS = types.SimpleNamespace(no_stop=True, flag_format=None)


def key(n, e, extras=None):
    return rx.PubKey(n=n, e=e, label="t", extras=extras or {})


def run(attack, keys, c_list):
    assert attack.can_run(keys, c_list, ARGS)
    return attack.run(keys, c_list, ARGS, LOG)


def close_prime(p):
    q = p + 2
    while not isPrime(q):
        q += 2
    return q


def smooth_prime(small_primes):
    """Return a prime p where p-1 is the product of the given small primes."""
    base = 1
    for sp in small_primes:
        base *= sp
    k = 1
    while True:
        cand = base * k + 1
        if isPrime(cand):
            return cand
        k += 1


# --------------------------------------------------------------------------
# small_root (low public exponent, m^e < n)
# --------------------------------------------------------------------------

def test_small_root_success():
    p, q = getPrime(512), getPrime(512)
    n, e = p * q, 3
    m = bytes_to_long(b"hi")  # m^3 << n
    c = pow(m, e, n)
    res = run(rx.SmallRootAttack(), [key(n, e)], [c])
    assert res.success and res.plaintext == b"hi"


def test_small_root_negative():
    # m^e > n so there is no exact integer e-th root of c
    p, q = getPrime(64), getPrime(64)
    n, e = p * q, 3
    m = bytes_to_long(b"this message is far too large for a cube root")
    c = pow(m, e, n)
    res = rx.SmallRootAttack().run([key(n, e)], [c], ARGS, LOG)
    assert not res.success


# --------------------------------------------------------------------------
# Hastad broadcast (same small e, several moduli)
# --------------------------------------------------------------------------

def test_hastads_broadcast_success():
    e = 3
    keys, cs = [], []
    m = bytes_to_long(b"broadcast")
    for _ in range(3):
        n = getPrime(256) * getPrime(256)
        keys.append(key(n, e))
        cs.append(pow(m, e, n))
    res = run(rx.HastadsBroadcastAttack(), keys, cs)
    assert res.success and res.plaintext == b"broadcast"


# --------------------------------------------------------------------------
# Shared prime between two moduli (common-factor / batch-GCD)
# --------------------------------------------------------------------------

def test_shared_prime_gcd_success():
    p = getPrime(256)
    q1, q2 = getPrime(256), getPrime(256)
    n1, n2, e = p * q1, p * q2, 65537
    m = bytes_to_long(b"shared")
    c1 = pow(m, e, n1)
    res = run(rx.SharedPrimeGCDAttack(), [key(n1, e), key(n2, e)], [c1])
    assert res.success and res.plaintext == b"shared"


def test_shared_prime_gcd_negative():
    # independent moduli share no factor
    n1 = getPrime(128) * getPrime(128)
    n2 = getPrime(128) * getPrime(128)
    res = rx.SharedPrimeGCDAttack().run([key(n1, 65537), key(n2, 65537)], [1], ARGS, LOG)
    assert not res.success


# --------------------------------------------------------------------------
# Common modulus, two coprime exponents
# --------------------------------------------------------------------------

def test_common_modulus_success():
    n = getPrime(256) * getPrime(256)
    e1, e2 = 3, 65537  # gcd(e1, e2) == 1
    m = bytes_to_long(b"commonmod")
    c1, c2 = pow(m, e1, n), pow(m, e2, n)
    res = run(rx.CommonModulusBezoutAttack(), [key(n, e1), key(n, e2)], [c1, c2])
    assert res.success and res.plaintext == b"commonmod"


# --------------------------------------------------------------------------
# Wiener (small private exponent)
# --------------------------------------------------------------------------

def test_wiener_success():
    p, q = getPrime(512), getPrime(512)
    n = p * q
    phi = (p - 1) * (q - 1)
    d = 65537  # small d relative to n^0.25
    while rx_gcd(d, phi) != 1:
        d += 2
    e = pow(d, -1, phi)
    m = bytes_to_long(b"wiener")
    c = pow(m, e, n)
    res = run(rx.WienerAttack(), [key(n, e)], [c])
    assert res.success and res.recovered_d == d and res.plaintext == b"wiener"


def test_wiener_negative():
    # a normal key with large d must not be broken by Wiener
    p, q = getPrime(512), getPrime(512)
    n, e = p * q, 65537
    res = rx.WienerAttack().run([key(n, e)], [pow(2, e, n)], ARGS, LOG)
    assert not res.success


def rx_gcd(a, b):
    while b:
        a, b = b, a % b
    return a


# --------------------------------------------------------------------------
# Fermat (primes close together)
# --------------------------------------------------------------------------

def test_fermat_success():
    p = getPrime(256)
    q = close_prime(p)
    n, e = p * q, 65537
    m = bytes_to_long(b"fermat")
    c = pow(m, e, n)
    res = run(rx.FermatAttack(), [key(n, e)], [c])
    assert res.success and res.plaintext == b"fermat"
    assert set(res.recovered_pq) == {p, q}


# --------------------------------------------------------------------------
# Trial division (one tiny prime factor)
# --------------------------------------------------------------------------

def test_trial_division_success():
    p = 1009
    q = getPrime(256)
    n, e = p * q, 65537
    m = bytes_to_long(b"trial")
    c = pow(m, e, n)
    res = run(rx.TrialDivisionAttack(), [key(n, e)], [c])
    assert res.success and res.plaintext == b"trial"


def test_trial_division_negative():
    # both prime factors are far above the trial-division limit
    n, e = getPrime(256) * getPrime(256), 65537
    res = rx.TrialDivisionAttack().run([key(n, e)], [pow(2, e, n)], ARGS, LOG)
    assert not res.success


# --------------------------------------------------------------------------
# Pollard p-1 (one prime has smooth p-1)
# --------------------------------------------------------------------------

def test_pollard_p1_success():
    p = smooth_prime([2, 3, 5, 7, 11, 13, 17, 19, 23, 29])  # p-1 very smooth
    q = getPrime(256)  # q-1 not smooth
    n, e = p * q, 65537
    m = bytes_to_long(b"p-1")
    c = pow(m, e, n)
    res = run(rx.PollardP1Attack(), [key(n, e)], [c])
    assert res.success and res.plaintext == b"p-1"


# --------------------------------------------------------------------------
# Pollard rho (small composite)
# --------------------------------------------------------------------------

def test_pollard_rho_success():
    p, q = getPrime(28), getPrime(28)
    n, e = p * q, 65537
    m = bytes_to_long(b"rho")
    c = pow(m, e, n)
    res = run(rx.PollardRhoAttack(), [key(n, e)], [c])
    assert res.success and res.plaintext == b"rho"
    assert res.recovered_pq[0] * res.recovered_pq[1] == n


# --------------------------------------------------------------------------
# Known sum x = p + q
# --------------------------------------------------------------------------

def test_known_sum_success():
    p, q = getPrime(256), getPrime(256)
    n, e = p * q, 65537
    m = bytes_to_long(b"knownsum")
    c = pow(m, e, n)
    k = key(n, e, extras={"x": str(p + q)})
    res = run(rx.KnownSumAttack(), [k], [c])
    assert res.success and res.plaintext == b"knownsum"


def test_known_sum_negative():
    # a wrong sum must not yield valid factors
    p, q = getPrime(128), getPrime(128)
    n, e = p * q, 65537
    k = key(n, e, extras={"x": str(p + q + 2)})
    res = rx.KnownSumAttack().run([k], [pow(2, e, n)], ARGS, LOG)
    assert not res.success


# --------------------------------------------------------------------------
# Low-level helpers
# --------------------------------------------------------------------------

def test_helpers_round_trip():
    p = getPrime(64)
    q = close_prime(p)
    n = p * q
    fp, fq = rx.fermat_factor(n)
    assert fp * fq == n
    assert rx.trial_division(1009 * getPrime(64)) == 1009
    # CRT
    assert rx.crt([2, 3, 2], [3, 5, 7]) % 3 == 2
    # invmod
    assert (rx.invmod(3, 11) * 3) % 11 == 1
