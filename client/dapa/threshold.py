"""Chiave di soglia del consorzio e cifratura ElGamal dell'identita' (punto 3).

Schema (minimo, per lo studio di fattibilita'):

DKG di Feldman tra gli n validatori, soglia t:
  - il validatore i sceglie un polinomio f_i di grado t-1 su Z_l (l = ordine di G)
    e pubblica gli impegni A_ik = a_ik * G (on-chain);
  - consegna a ogni validatore j la quota f_i(j) (canale privato, qui simulato);
  - j verifica f_i(j) * G == sum_k j^k * A_ik e calcola s_j = sum_i f_i(j);
  - chiave pubblica del consorzio PK = sum_i A_i0. La chiave privata
    s = sum_i f_i(0) non viene mai ricostruita da nessuno.

Cifratura (dentro il circuito, a ogni autenticazione):
  r casuale,  C1 = r*G,  K = r*PK,  C2 = foglia + Poseidon(K.x, K.y)  (mod p)

Reveal: ogni validatore j pubblica D_j = s_j * C1. Con t contributi:
  K = sum_j lambda_j * D_j  (Lagrange in x=0, mod l)  e  foglia = C2 - Poseidon(K).
"""
import secrets

from . import babyjub as bj
from .poseidon import FIELD_MODULUS, poseidon2

L = bj.ORDER


# ---------------------------------------------------------------------------
# DKG di Feldman
# ---------------------------------------------------------------------------

def dkg_deal(t, xs):
    """Contributo di un validatore: impegni pubblici e quote per ciascun x in xs."""
    coeffs = [secrets.randbelow(L - 1) + 1 for _ in range(t)]
    commitments = [bj.mul(a, bj.G) for a in coeffs]
    shares = {}
    for x in xs:
        acc = 0
        for a in reversed(coeffs):
            acc = (acc * x + a) % L
        shares[x] = acc
    return commitments, shares


def dkg_verify_share(x, share, commitments):
    """Verifica di Feldman: share * G == sum_k x^k * A_k."""
    expected = bj.INFINITY
    for k, a_k in enumerate(commitments):
        expected = bj.add(expected, bj.mul(pow(x, k, L), a_k))
    return bj.mul(share, bj.G) == expected


def public_key(all_commitments):
    pk = bj.INFINITY
    for c in all_commitments:
        pk = bj.add(pk, c[0])
    return pk


# ---------------------------------------------------------------------------
# Cifratura e decifratura a soglia
# ---------------------------------------------------------------------------

def mask(k_point):
    return poseidon2(k_point[0], k_point[1])


def encrypt(leaf, pk, r=None):
    """Riferimento in Python di quanto calcola il circuito (usato nei test)."""
    r = r if r is not None else secrets.randbelow(L - 1) + 1
    c1 = bj.mul(r, bj.G)
    c2 = (leaf + mask(bj.mul(r, pk))) % FIELD_MODULUS
    return r, c1, c2


def partial_decrypt(share, c1):
    return bj.mul(share, c1)


def lagrange_at_zero(xs):
    coeffs = {}
    for i in xs:
        num, den = 1, 1
        for j in xs:
            if i != j:
                num = num * (-j) % L
                den = den * (i - j) % L
        coeffs[i] = num * pow(den, L - 2, L) % L
    return coeffs


def combine(partials, c2):
    """partials: {x: D_x}. Restituisce la foglia decifrata."""
    lam = lagrange_at_zero(list(partials))
    k = bj.INFINITY
    for x, d in partials.items():
        k = bj.add(k, bj.mul(lam[x], d))
    return (c2 - mask(k)) % FIELD_MODULUS


def random_scalar():
    return secrets.randbelow(L - 1) + 1
