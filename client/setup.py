"""Setup on-chain eseguito una volta dopo il deploy del chaincode (startup.bat).

  1. per ogni altezza con circuito disponibile (circuits/height_N): crea l'albero
     Merkle on-chain e registra la verification key (admin di Transport);
  2. DKG tra i 4 validatori: genera la chiave pubblica di soglia del consorzio,
     sotto cui i veicoli cifrano la propria identita' a ogni autenticazione.
Tutte le operazioni sono idempotenti.
"""
import sys

from dapa import accountability, fabric, zkp


def main():
    heights = zkp.available_heights()
    if not heights:
        print('[ERRORE] Nessun circuito trovato in circuits/height_N.')
        return 1
    failed = False
    for h in heights:
        for label, fn in (('albero Merkle', zkp.init_tree), ('verification key', zkp.ensure_verification_key)):
            res = fn(h)
            if fabric.ok(res):
                print(f'[OK] Altezza {h}: {label} pronto.')
            else:
                failed = True
                print(f'[ERRORE] Altezza {h}: {label}: {fabric.error_message(res)}')

    if accountability.consortium_key_exists():
        print('[OK] Chiave di soglia del consorzio gia\' presente (DKG gia\' eseguito).')
    else:
        try:
            pk = accountability.run_dkg()
            print(f'[OK] DKG completato: chiave del consorzio ({str(pk[0])[:16]}..., {str(pk[1])[:16]}...)')
            print('     Quote dei validatori salvate in client/.validators/')
        except RuntimeError as e:
            failed = True
            print(f'[ERRORE] DKG: {e}')

    for h in heights:
        print(f'     Capacita\' albero altezza {h}: {2 ** h} veicoli')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
