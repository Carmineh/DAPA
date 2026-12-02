"""Imposta il BatchTimeout dell'orderer in network/configtx.yaml.

Uso: python set_batch_timeout.py 250ms   (poi riavviare la rete: la modifica
entra nel blocco genesis generato da startup.bat)
"""
import os
import re
import sys

from dapa.config import PROJECT_ROOT

PATH = os.path.join(PROJECT_ROOT, 'network', 'configtx.yaml')


def main():
    if len(sys.argv) != 2 or not re.fullmatch(r'\d+(ms|s)', sys.argv[1]):
        raise SystemExit('Uso: python set_batch_timeout.py <valore>, es. 250ms oppure 2s')
    with open(PATH, 'rb') as f:
        text = f.read().decode('utf-8')
    new, n = re.subn(r'(^\s*BatchTimeout:\s*)\S+', r'\g<1>' + sys.argv[1], text, count=1, flags=re.MULTILINE)
    if n != 1:
        raise SystemExit('BatchTimeout non trovato in network/configtx.yaml')
    with open(PATH, 'wb') as f:
        f.write(new.encode('utf-8'))
    print(f'BatchTimeout impostato a {sys.argv[1]} (riavviare la rete per applicarlo)')


if __name__ == '__main__':
    main()
