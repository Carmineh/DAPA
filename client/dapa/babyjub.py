"""Curva BabyJubJub (twisted Edwards su BN254), parametri identici a "ecc/babyjubjubParams" di ZoKrates.

Usata per la chiave di soglia del consorzio e per la cifratura ElGamal
dell'identita' del veicolo (accountability, punto 3).
"""
from .poseidon import FIELD_MODULUS as P

A = 168700
D = 168696
COFACTOR = 8
# Ordine del sottogruppo primo generato da G
ORDER = 2736030358979909402780800718157159386076813972158567259200215660948447373041
G = (16540640123574156134436876038791482806971768689494387082833631921987005038935,
     20819045374670962167435360035096875258406992893633759881276124905556507972311)
INFINITY = (0, 1)


def _inv(x):
    return pow(x, P - 2, P)


def add(p1, p2):
    u1, v1 = p1
    u2, v2 = p2
    t = D * u1 * u2 * v1 * v2 % P
    u = (u1 * v2 + v1 * u2) * _inv((1 + t) % P) % P
    v = (v1 * v2 - A * u1 * u2) * _inv((1 - t) % P) % P
    return (u, v)


def neg(p):
    return ((-p[0]) % P, p[1])


def mul(k, p):
    """Moltiplicazione scalare (double-and-add)."""
    k = k % (ORDER * COFACTOR)
    acc = INFINITY
    while k:
        if k & 1:
            acc = add(acc, p)
        p = add(p, p)
        k >>= 1
    return acc


def on_curve(p):
    u, v = p
    uu, vv = u * u % P, v * v % P
    return (A * uu + vv) % P == (1 + D * uu * vv) % P


def in_subgroup(p):
    return on_curve(p) and mul(ORDER, p) == INFINITY


def to_json(p):
    return [str(p[0]), str(p[1])]


def from_json(a):
    return (int(a[0]), int(a[1]))
