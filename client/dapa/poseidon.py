"""Poseidon a 2 input, identico a "hashes/poseidon/poseidon" di ZoKrates.

Le costanti (poseidon_t3.json) sono estratte dalla libreria standard di ZoKrates;
l'implementazione e' verificata contro i witness generati da ZoKrates e contro
il valore di riferimento Poseidon([1, 2]) di circomlib.
"""
import json
import os

FIELD_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617

with open(os.path.join(os.path.dirname(__file__), 'poseidon_t3.json'), 'r', encoding='utf-8') as _f:
    _k = json.load(_f)
_T = _k['t']
_FULL = _k['full_rounds']
_PARTIAL = _k['partial_rounds']
_C = [int(x) for x in _k['C']]
_M = [[int(x) for x in row] for row in _k['M']]


def poseidon2(a, b):
    p = FIELD_MODULUS
    state = [0, a % p, b % p]
    half = _FULL // 2
    for r in range(_FULL + _PARTIAL):
        state = [(state[i] + _C[r * _T + i]) % p for i in range(_T)]
        state[0] = pow(state[0], 5, p)
        if r < half or r >= half + _PARTIAL:
            state[1:] = [pow(x, 5, p) for x in state[1:]]
        state = [sum(_M[i][j] * state[j] for j in range(_T)) % p for i in range(_T)]
    return state[0]


def leaf(sk):
    """Foglia dell'albero / commitment del veicolo: Poseidon(sk, 0)."""
    return poseidon2(sk, 0)


def nullifier(sk, id_evento):
    return poseidon2(sk, id_evento)


assert poseidon2(1, 2) == 7853200120776062878684798364095072458815029376092732009249414926327459813530
