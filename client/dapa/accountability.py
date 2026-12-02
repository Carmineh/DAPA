"""Operazioni di accountability lato client: DKG dei validatori, report di
misconduct, richiesta di reveal e decifrature parziali.

Simulazione dello studio di fattibilita': i 4 validatori girano tutti su questo
PC. Nel sistema reale ogni validatore esegue `dkg` sulla propria macchina e
consegna le quote agli altri su un canale privato; qui le quote finali di ogni
validatore vengono salvate in client/.validators/<org>.json (escluso da git).
"""
import json
import os

from . import babyjub as bj, fabric, threshold
from .config import threshold_params

VALIDATORS_DIR = os.path.join(os.path.dirname(__file__), '..', '.validators')


# ---------------------------------------------------------------------------
# DKG
# ---------------------------------------------------------------------------

def consortium_key_exists():
    return fabric.ok(fabric.query('GetConsortiumKey'))


def run_dkg():
    """Esegue il DKG di Feldman tra i validatori e pubblica gli impegni on-chain.

    Restituisce la chiave pubblica del consorzio. Ogni validatore verifica le
    quote ricevute dagli altri rispetto agli impegni pubblicati (Feldman).
    """
    n, t = threshold_params()
    validators = list(fabric.VALIDATOR_SHARE_INDEX)
    xs = [fabric.VALIDATOR_SHARE_INDEX[v] for v in validators]
    assert len(validators) == n

    # Fase 1: ogni validatore sceglie il proprio polinomio
    deals = {v: threshold.dkg_deal(t, xs) for v in validators}

    # Fase 2: pubblicazione degli impegni on-chain (ognuno con la propria identita')
    for v in validators:
        commitments = json.dumps([bj.to_json(c) for c in deals[v][0]])
        res = fabric.invoke('SubmitDKGCommitments', commitments, org=v)
        if not fabric.ok(res):
            raise RuntimeError(f'DKG, impegni di {v}: {fabric.error_message(res)}')

    # Fase 3: ogni validatore verifica le quote ricevute e calcola la propria
    onchain = {c['validator']: [bj.from_json(p) for p in c['commitments']]
               for c in fabric.query_json('GetDKGCommitments')}
    os.makedirs(VALIDATORS_DIR, exist_ok=True)
    for v in validators:
        x = fabric.VALIDATOR_SHARE_INDEX[v]
        share = 0
        for dealer in validators:
            received = deals[dealer][1][x]
            if not threshold.dkg_verify_share(x, received, onchain[fabric.ORGS[dealer].msp_id]):
                raise RuntimeError(f'DKG: quota di {dealer} per {v} non coerente con gli impegni')
            share = (share + received) % threshold.L
        with open(os.path.join(VALIDATORS_DIR, f'{v}.json'), 'w', encoding='utf-8') as f:
            json.dump({'validator': v, 'x': x, 'share': str(share)}, f)

    return bj.from_json(fabric.query_json('GetConsortiumKey')['pk'])


def load_share(validator):
    path = os.path.join(VALIDATORS_DIR, f'{validator}.json')
    if not os.path.exists(path):
        raise RuntimeError(f'Quota del validatore {validator} non trovata in client/.validators '
                           '(il DKG e\' stato eseguito su un altro PC o la cartella e\' stata cancellata)')
    with open(path, 'r', encoding='utf-8') as f:
        return int(json.load(f)['share'])


# ---------------------------------------------------------------------------
# Misconduct e reveal
# ---------------------------------------------------------------------------

def witness(report_id, nullifier, evidence, rsu_user):
    """Firma del report da parte di una RSU (rsu_user = 1, 2: identita' distinte)."""
    return fabric.invoke('WitnessMisconduct', report_id, nullifier, evidence, org='rsu', user=rsu_user)


def request_reveal(request_id, report_id):
    return fabric.invoke('RequestReveal', request_id, report_id, org='transport')


def submit_partial(request_id, validator):
    """Il validatore calcola D = s_j * C1 con la propria quota e lo pubblica."""
    req = fabric.query_json('ReadRevealRequest', request_id, org=validator)
    c1 = bj.from_json(req['c1'])
    d = threshold.partial_decrypt(load_share(validator), c1)
    return fabric.invoke('SubmitPartialDecryption', request_id, json.dumps(bj.to_json(d)), org=validator)


def finalize(request_id, org='transport'):
    """Combina i contributi (almeno t) e identifica il veicolo."""
    return fabric.invoke('FinalizeReveal', request_id, org=org)


def read_request(request_id):
    return fabric.query_json('ReadRevealRequest', request_id, org='transport')
