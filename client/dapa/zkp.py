"""Chiavi del veicolo, percorsi Merkle on-chain e generazione delle prove ZoKrates."""
import hashlib
import json
import os
import secrets
import subprocess

from . import fabric
from .config import PROJECT_ROOT, circuit_dir
from . import babyjub, threshold
from .poseidon import FIELD_MODULUS, leaf, nullifier, poseidon2

# Input pubblici del circuito: [id_evento, pk.x, pk.y, nullifier, radice, c1.x, c1.y, c2]
IDX_EVENTO, IDX_PKX, IDX_PKY, IDX_NULLIFIER, IDX_ROOT, IDX_C1X, IDX_C1Y, IDX_C2 = range(8)

ZOKRATES_IMAGE = 'zokrates/zokrates'


# ---------------------------------------------------------------------------
# Chiavi del veicolo
# ---------------------------------------------------------------------------

def new_vehicle_secret():
    """Genera la chiave segreta del veicolo e il commitment Poseidon(sk, 0)."""
    sk = secrets.randbelow(FIELD_MODULUS - 1) + 1
    return sk, str(leaf(sk))


def message_hash(message):
    """SHA-256 del messaggio troncato a 248 bit (elemento di campo, come nel chaincode)."""
    return int.from_bytes(hashlib.sha256(message.encode('utf-8')).digest(), 'big') >> 8


def event_id(message, timestamp):
    """id_evento = Poseidon(H(messaggio), timestamp): lega la prova al messaggio V2X.

    Il nullifier Poseidon(sk, id_evento) cambia a ogni messaggio, quindi due
    messaggi dello stesso veicolo non sono collegabili; lo stesso messaggio
    con lo stesso timestamp e' un replay.
    """
    return poseidon2(message_hash(message), int(timestamp))


# ---------------------------------------------------------------------------
# Setup on-chain (alberi e verification key)
# ---------------------------------------------------------------------------

def available_heights():
    """Altezze per cui esistono circuito e chiavi in circuits/height_N."""
    hs = []
    for name in os.listdir(os.path.join(PROJECT_ROOT, 'circuits')):
        if name.startswith('height_') and os.path.exists(os.path.join(PROJECT_ROOT, 'circuits', name, 'verification.key')):
            hs.append(int(name.split('_')[1]))
    return sorted(hs)


def load_verification_key(height):
    with open(os.path.join(circuit_dir(height), 'verification.key'), 'r', encoding='utf-8') as f:
        return f.read()


def ensure_verification_key(height):
    """Registra la VK on-chain (operazione idempotente, admin di Transport)."""
    return fabric.invoke('SetVerificationKey', height, load_verification_key(height),
                         org='transport', admin=True)


def init_tree(height):
    """Crea l'albero Merkle on-chain (prima di qualunque registrazione)."""
    return fabric.invoke('InitMerkleTree', height, org='transport', admin=True)


# ---------------------------------------------------------------------------
# Percorsi Merkle e prove
# ---------------------------------------------------------------------------

def consortium_key():
    """Chiave pubblica di soglia del consorzio (generata dal DKG)."""
    return babyjub.from_json(fabric.query_json('GetConsortiumKey')['pk'])


def get_merkle_proof(height, leaf_index, org='rsu'):
    """Percorso di inclusione della foglia rispetto alla radice corrente (letto dal ledger)."""
    return fabric.query_json('GetMerkleProof', height, leaf_index, org=org)


def runtime_dir(height):
    return f'circuits/height_{height}/runtime'


class Prover:
    """Genera prove Groth16 con ZoKrates in Docker.

    Con persistent=True avvia un container che resta attivo (docker exec),
    evitando il costo di avvio di `docker run` a ogni prova.
    """

    def __init__(self, persistent=False, name='dapa_zokrates'):
        self.persistent = persistent
        self.name = name

    def __enter__(self):
        if self.persistent:
            subprocess.run(['docker', 'rm', '-f', self.name], capture_output=True)
            res = subprocess.run(['docker', 'run', '-d', '--rm', '--name', self.name,
                                  '-v', f'{PROJECT_ROOT}:/workspace', '-w', '/workspace',
                                  ZOKRATES_IMAGE, 'sleep', 'infinity'], capture_output=True, text=True)
            if res.returncode != 0:
                raise RuntimeError(f'Impossibile avviare ZoKrates: {res.stderr}')
        return self

    def __exit__(self, *exc):
        if self.persistent:
            subprocess.run(['docker', 'kill', self.name], capture_output=True)

    def _zokrates(self, args):
        if self.persistent:
            cmd = ['docker', 'exec', self.name, 'zokrates'] + args
        else:
            cmd = ['docker', 'run', '--rm', '-v', f'{PROJECT_ROOT}:/workspace', '-w', '/workspace',
                   ZOKRATES_IMAGE, 'zokrates'] + args
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f'ZoKrates {args[0]} fallito: {res.stderr or res.stdout}')
        return res

    def compute_witness(self, height, sk, merkle_proof, id_evento, pk, r=None):
        """Witness del circuito; r e' la casualita' della cifratura ElGamal (nuova a ogni prova)."""
        rel = f'circuits/height_{height}'
        os.makedirs(os.path.join(PROJECT_ROOT, runtime_dir(height)), exist_ok=True)
        r = r if r is not None else threshold.random_scalar()
        siblings = [str(s) for s in merkle_proof['siblings']]
        bits = ['1' if b else '0' for b in merkle_proof['pathBits']]
        args = ['compute-witness', '-i', f'{rel}/out', '-o', f'{runtime_dir(height)}/witness',
                '-a', str(sk)] + siblings + bits + [str(r), str(id_evento), str(pk[0]), str(pk[1])]
        self._zokrates(args)

    def generate_proof(self, height):
        rel = f'circuits/height_{height}'
        self._zokrates(['generate-proof', '-i', f'{rel}/out', '-p', f'{rel}/proving.key',
                        '-w', f'{runtime_dir(height)}/witness', '-j', f'{runtime_dir(height)}/proof.json'])
        with open(os.path.join(PROJECT_ROOT, runtime_dir(height), 'proof.json'), 'r', encoding='utf-8') as f:
            return json.load(f)

    def prove(self, height, sk, merkle_proof, id_evento, pk):
        self.compute_witness(height, sk, merkle_proof, id_evento, pk)
        return self.generate_proof(height)

    def exec_overhead(self):
        """Costo di un comando vuoto nel container (docker exec): va sottratto ai tempi di ZoKrates."""
        cmd = ['docker', 'exec', self.name, 'true'] if self.persistent else \
            ['docker', 'run', '--rm', ZOKRATES_IMAGE, 'true']
        subprocess.run(cmd, capture_output=True)

    def constraints(self, height):
        """Numero di vincoli del circuito compilato (zokrates inspect)."""
        res = self._zokrates(['inspect', '-i', f'circuits/height_{height}/out'])
        for line in res.stdout.splitlines():
            if 'constraint' in line.lower():
                digits = ''.join(ch for ch in line if ch.isdigit())
                if digits:
                    return int(digits)
        return None


def public_inputs(proof):
    """(id_evento, nullifier, radice) come stringhe esadecimali."""
    inputs = proof['inputs']
    return inputs[IDX_EVENTO], inputs[IDX_NULLIFIER], inputs[IDX_ROOT]


def ciphertext(proof):
    """Cifratura della foglia contenuta nella prova: (C1, C2)."""
    i = [int(x, 16) for x in proof['inputs']]
    return (i[IDX_C1X], i[IDX_C1Y]), i[IDX_C2]


def check_proof_matches(proof, sk, id_evento, merkle_proof, pk):
    """Controllo locale: gli output del circuito coincidono con i valori attesi."""
    i = [int(x, 16) for x in proof['inputs']]
    return (i[IDX_EVENTO] == id_evento and (i[IDX_PKX], i[IDX_PKY]) == tuple(pk)
            and i[IDX_NULLIFIER] == nullifier(sk, id_evento) and i[IDX_ROOT] == int(merkle_proof['root']))
