"""Demo interattiva del prototipo DAPA.

1) registrazione di un veicolo (foglia nell'albero Merkle on-chain)
2) autenticazione anonima con prova ZoKrates (identita' cifrata per il consorzio)
3) revoca
4) misconduct e reveal a soglia dell'ultima autenticazione
"""
import json
import os
import secrets
import time

from dapa import accountability, fabric, wallet, zkp
from dapa.config import merkle_height, threshold_params

LAST_AUTH = os.path.join(wallet.WALLET_DIR, '_ultima_autenticazione.json')


def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')


def header(title):
    clear_screen()
    print('=================================================================')
    print(f'DAPA DEMO: {title}')
    print('=================================================================\n')


def pause():
    input('\nPremere Invio per tornare al Menu principale...')


def report(res, success_msg):
    if fabric.ok(res):
        print(f'[SUCCESS] {success_msg}')
        return True
    print('[RIFIUTATA] ' + fabric.error_message(res).splitlines()[-1][:400])
    return False


def register_vehicle(id_veicolo, org='manufa'):
    sk, commitment = zkp.new_vehicle_secret()
    res = fabric.invoke('RegisterVehicle', id_veicolo, commitment, org=org)
    if fabric.ok(res):
        wallet.save(id_veicolo, sk)
    return res, sk, commitment


# ---------------------------------------------------------------------------
# 1) Registrazione
# ---------------------------------------------------------------------------

def demo_registration():
    header('[FASE 3] REGISTRAZIONE DEL VEICOLO')
    id_veicolo = input('ID del veicolo (default: Auto_LEON): ').strip() or 'Auto_LEON'

    print('\n[*] Il costruttore (Manufacturer A) registra il veicolo...')
    res, sk, commitment = register_vehicle(id_veicolo)
    print(f'    - Chiave privata (sk, resta nell\'OBU): {sk}')
    print(f'    - Commitment = Poseidon(sk, 0):        {commitment}')
    if report(res, f'Veicolo {id_veicolo} registrato: la foglia e\' stata inserita negli alberi Merkle on-chain.'):
        record = fabric.query_json('ReadVehicle', id_veicolo)
        info = fabric.query_json('GetTreeInfo', merkle_height())
        print(f'    * Posizione nell\'albero: foglia {record["leafIndex"]}')
        print(f'    * Veicoli nell\'albero (anonymity set): {info["nextIndex"]}')
        print('    * Il VIN non e\' sul ledger: lo conosce solo il costruttore che ha registrato il veicolo.')

    print('\n[*] Controllo d\'accesso: una RSU tenta di registrare un veicolo...')
    res, *_ = register_vehicle(id_veicolo + '_rsu', org='rsu')
    report(res, 'ATTENZIONE: registrazione accettata da un\'organizzazione non autorizzata!')
    pause()


# ---------------------------------------------------------------------------
# 2) Autenticazione ZKP
# ---------------------------------------------------------------------------

def demo_zkp_authentication():
    header('[FASE 4] AUTENTICAZIONE ANONIMA CON ZK-SNARK')
    height = merkle_height()

    ids = [i for i in wallet.list_ids() if not i.startswith('_')]
    if not ids:
        print('[ERRORE] Nessun veicolo nel portafoglio locale: registrane uno con l\'opzione 1.')
        pause()
        return
    default = ids[-1]
    id_veicolo = input(f'Veicolo da autenticare (default: {default}): ').strip() or default
    sk = wallet.load(id_veicolo)
    if sk is None:
        print(f'[ERRORE] Chiave segreta di {id_veicolo} non trovata in client/.wallet.')
        pause()
        return

    try:
        record = fabric.query_json('ReadVehicle', id_veicolo)
        merkle_proof = zkp.get_merkle_proof(height, record['leafIndex'])
        pk = zkp.consortium_key()
    except RuntimeError as e:
        print(f'[ERRORE] {e}')
        pause()
        return
    print(f'[1/3] Percorso Merkle letto dal ledger (foglia {record["leafIndex"]}, altezza {height})')
    print(f'      Radice corrente: {merkle_proof["root"]}')
    print(f'      Chiave di soglia del consorzio: ({str(pk[0])[:12]}..., {str(pk[1])[:12]}...)')

    message = input('\nMessaggio V2X da autenticare (default: frenata di emergenza): ').strip() \
        or 'DENM: frenata di emergenza, A1 km 412 dir. Nord'
    timestamp = int(time.time())
    id_evento = zkp.event_id(message, timestamp)
    print(f'\n[2/3] Generazione della prova Groth16 con ZoKrates...')
    print(f'      id_evento = Poseidon(H(messaggio), timestamp): la prova vale solo per questo messaggio.')
    print('      La prova contiene anche la cifratura della foglia sotto la chiave del consorzio.')
    try:
        t0 = time.perf_counter()
        proof = zkp.Prover().prove(height, sk, merkle_proof, id_evento, pk)
        print(f'      Prova generata in {time.perf_counter() - t0:.1f} s (incluso l\'avvio di Docker)')
    except RuntimeError as e:
        print(f'[ERRORE] {e}')
        pause()
        return
    proof_str = json.dumps(proof)
    _, nullifier, root = zkp.public_inputs(proof)

    print('\n[3/3] Scenario da testare:')
    print(' 1) Transazione onesta')
    print(' 2) Replay: la stessa prova inviata due volte')
    print(' 3) Timestamp alterato (la prova dichiara un altro istante)')
    print(' 4) Radice sostituita (dichiarata diversa da quella della prova)')
    print(' 5) Nullifier sostituito (tentativo di aggirare l\'anti-replay)')
    print(' 6) Chiamante non autorizzato (un costruttore invece di una RSU)')
    print(' 7) Messaggio sostituito (stessa prova, altro messaggio)')
    scen = input('Seleziona scenario (1-7): ').strip()

    arg_msg, arg_ts, arg_root, arg_null, caller = message, timestamp, root, nullifier, 'rsu'
    if scen == '3':
        arg_ts -= 1000
    elif scen == '4':
        arg_root = hex(secrets.randbelow(zkp.FIELD_MODULUS))
    elif scen == '5':
        arg_null = hex(secrets.randbelow(zkp.FIELD_MODULUS))
    elif scen == '6':
        caller = 'manufa'
    elif scen == '7':
        arg_msg = 'DENM: strada libera, nessun pericolo'

    def send():
        print(f'\n[*] VerifyProof inviata come {fabric.ORGS[caller].msp_id}...')
        return fabric.invoke('VerifyProof', proof_str, arg_msg, arg_null, arg_root, arg_ts, height, org=caller)

    if report(send(), 'Prova valida: la RSU autorizza il veicolo senza sapere quale sia.'):
        with open(LAST_AUTH, 'w', encoding='utf-8') as f:
            json.dump({'idVeicolo': id_veicolo, 'nullifier': nullifier}, f)
        print('    (autenticazione salvata: con l\'opzione 4 si puo\' simulare un misconduct su di essa)')
    if scen == '2':
        report(send(), 'ATTENZIONE: replay accettato!')
    pause()


# ---------------------------------------------------------------------------
# 3) Revoca
# ---------------------------------------------------------------------------

def demo_revocation():
    header('[FASE 3] REVOCA DI UN VEICOLO')
    id_veicolo = input('ID del veicolo da revocare: ').strip()
    if not id_veicolo:
        print('[ERRORE] Inserire un ID valido.')
        pause()
        return

    res = fabric.query('ReadVehicle', id_veicolo)
    if not fabric.ok(res):
        print(f'[-] Il veicolo {id_veicolo} non esiste.')
        pause()
        return
    print(res.stdout.strip())

    if input(f'\nRevocare {id_veicolo}? (s/n): ').strip().lower() != 's':
        pause()
        return

    print('\n[*] Tentativo di revoca da parte di un costruttore (non autorizzato)...')
    report(fabric.invoke('RevokeVehicle', id_veicolo, org='manufa'),
           'ATTENZIONE: revoca accettata da un\'organizzazione non autorizzata!')

    print('\n[*] Revoca da parte dell\'autorita\' dei trasporti...')
    if report(fabric.invoke('RevokeVehicle', id_veicolo, org='transport'), 'Veicolo revocato.'):
        print('[+] La foglia del veicolo e\' stata azzerata e tutte le radici precedenti sono invalide:')
        print('    le prove gia\' generate (anche dal veicolo revocato) non sono piu\' accettate.')
    pause()


# ---------------------------------------------------------------------------
# 4) Misconduct e reveal a soglia
# ---------------------------------------------------------------------------

def demo_conditional_accountability():
    header('[FASE 5] MISCONDUCT E REVEAL A SOGLIA')
    n, t = threshold_params()
    if not os.path.exists(LAST_AUTH):
        print('[ERRORE] Nessuna autenticazione salvata: esegui prima l\'opzione 2 (scenario onesto).')
        pause()
        return
    with open(LAST_AUTH, 'r', encoding='utf-8') as f:
        auth = json.load(f)
    nullifier = auth['nullifier']
    auth_rec = fabric.query_json('ReadAuthentication', nullifier)
    print(f'Autenticazione sotto esame: nullifier {nullifier[:22]}...')
    print(f'Messaggio autenticato:      "{auth_rec["message"]}"')
    print('Le RSU vedono solo la prova anonima: non sanno quale veicolo l\'abbia inviata.\n')

    tag = secrets.token_hex(2).upper()
    report_id, request_id = f'REP_{tag}', f'REQ_{tag}'
    evidence = 'Falso allarme di frenata: nessun ostacolo rilevato dai sensori'

    print('[1/5] La prima RSU firma il report di misconduct...')
    report(accountability.witness(report_id, nullifier, evidence, rsu_user=1), 'Firma del testimone RSU #1 registrata.')
    print('\n[2/5] Law Enforcement prova ad aprire il reveal con un solo testimone...')
    report(accountability.request_reveal(request_id, report_id), 'ATTENZIONE: reveal aperto con un solo testimone!')
    print('\n      La seconda RSU conferma il report...')
    report(accountability.witness(report_id, nullifier, evidence, rsu_user=2), 'Firma del testimone RSU #2 registrata.')
    print('\n[3/5] Law Enforcement (Transport) apre la richiesta di reveal...')
    if not report(accountability.request_reveal(request_id, report_id), f'Richiesta {request_id} aperta.'):
        pause()
        return

    validators = list(fabric.VALIDATOR_SHARE_INDEX)
    print(f'\n[4/5] {t - 1} validatori pubblicano la propria decifratura parziale...')
    for v in validators[:t - 1]:
        report(accountability.submit_partial(request_id, v), f'Contributo di {fabric.ORGS[v].msp_id}.')
    print('      Un validatore corrotto (RSU) prova a contribuire una seconda volta...')
    report(accountability.submit_partial(request_id, validators[0]), 'ATTENZIONE: doppio contributo accettato!')
    req = accountability.read_request(request_id)
    print(f'      Stato: {req["status"]} ({len(req["partials"])} contributi su {t}): identita\' ancora protetta.')

    print(f'\n[5/5] Il terzo validatore contribuisce: quorum {t} su {n} raggiunto...')
    report(accountability.submit_partial(request_id, validators[t - 1]), f'Contributo di {fabric.ORGS[validators[t - 1]].msp_id}.')
    report(accountability.finalize(request_id), 'FinalizeReveal: contributi combinati.')
    req = accountability.read_request(request_id)

    print('\n=======================================================')
    print(f'   * Stato richiesta:     {req["status"]}')
    print(f'   * Veicolo identificato: {req.get("revealedVehicle", "-")}')
    print(f'   * Registrato da:        {req.get("registeredBy", "-")} (conosce il VIN)')
    print(f'   * Veicolo atteso:       {auth["idVeicolo"]}')
    print('=======================================================')
    pause()


def main_menu():
    actions = {
        '1': demo_registration,
        '2': demo_zkp_authentication,
        '3': demo_revocation,
        '4': demo_conditional_accountability,
    }
    while True:
        clear_screen()
        print('=================================================================')
        print('      DAPA Network - Connected Vehicles Security System Demo')
        print('=================================================================')
        print('  1) Registra un veicolo')
        print('  2) Autenticazione anonima via ZKP (prova generata con ZoKrates)')
        print('  3) Revoca un veicolo')
        print('  4) Misconduct e reveal a soglia dell\'ultima autenticazione')
        print('  5) Esci')
        print('=================================================================')
        scelta = input('Seleziona un\'opzione (1-5): ').strip()
        if scelta == '5':
            print('\nChiusura demo.')
            break
        action = actions.get(scelta)
        if action:
            action()
        else:
            print('\nOpzione non valida.')
            time.sleep(1.5)


if __name__ == '__main__':
    main_menu()
