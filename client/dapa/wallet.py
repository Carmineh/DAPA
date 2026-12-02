"""Portafoglio locale dei veicoli simulati (chiave segreta sk per ogni ID).

Nel sistema reale sk resta nell'OBU del veicolo; qui viene salvata in
client/.wallet/ (esclusa da git) per poter autenticare un veicolo registrato
in un momento successivo.
"""
import json
import os

WALLET_DIR = os.path.join(os.path.dirname(__file__), '..', '.wallet')


def save(id_veicolo, sk):
    os.makedirs(WALLET_DIR, exist_ok=True)
    with open(os.path.join(WALLET_DIR, f'{id_veicolo}.json'), 'w', encoding='utf-8') as f:
        json.dump({'idVeicolo': id_veicolo, 'sk': str(sk)}, f)


def load(id_veicolo):
    path = os.path.join(WALLET_DIR, f'{id_veicolo}.json')
    if not os.path.exists(path):
        return None
    with open(path, 'r', encoding='utf-8') as f:
        return int(json.load(f)['sk'])


def list_ids():
    if not os.path.isdir(WALLET_DIR):
        return []
    files = [f for f in os.listdir(WALLET_DIR) if f.endswith('.json')]
    files.sort(key=lambda f: os.path.getmtime(os.path.join(WALLET_DIR, f)))
    return [f[:-5] for f in files]
