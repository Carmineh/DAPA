"""Percorsi del progetto e lettura di config/config.json."""
import json
import os

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
CIRCUITS_DIR = os.path.join(PROJECT_ROOT, 'circuits')
DOCS_DIR = os.path.join(PROJECT_ROOT, 'docs')
CONFIG_PATH = os.path.join(PROJECT_ROOT, 'config', 'config.json')


def load_config():
    with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
        return json.load(f)


def merkle_height():
    return int(load_config()['merkle_tree']['height'])


def threshold_params():
    """Restituisce (n, t): numero di validatori e quorum per il reveal."""
    th = load_config()['threshold']
    return int(th['validators']), int(th['quorum'])


def circuit_dir(height):
    return os.path.join(CIRCUITS_DIR, f'height_{height}')
