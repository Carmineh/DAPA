"""Controllo end-to-end della rete DAPA: scrive l'esito in logs/check.log.

Passi: stato di Docker e dei container, alberi Merkle e verification key,
registrazione di un veicolo, percorso Merkle, generazione della prova con
ZoKrates, verifica on-chain, replay, revoca.
"""
import json
import os
import subprocess
import sys
import time
import traceback

from dapa import accountability, fabric, wallet, zkp
from dapa.config import PROJECT_ROOT, merkle_height

LOG_PATH = os.path.join(PROJECT_ROOT, 'logs', 'check.log')
_lines = []


def log(msg=''):
    print(msg)
    _lines.append(msg)
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with open(LOG_PATH, 'w', encoding='utf-8') as f:
        f.write('\n'.join(_lines) + '\n')


def step(name, res):
    if fabric.ok(res):
        log(f'[OK]     {name}')
        return True
    log(f'[ERRORE] {name}\n         {fabric.error_message(res)[-1500:]}')
    return False


def main():
    log(f'==== DAPA check {time.strftime("%Y-%m-%d %H:%M:%S")} ====')

    r = subprocess.run(['docker', 'ps', '--format', '{{.Names}}\t{{.Status}}'], capture_output=True, text=True)
    log('--- docker ps ---')
    log((r.stdout or r.stderr).strip())
    if r.returncode != 0:
        log('[ERRORE] Docker non risponde: avvia Docker Desktop e attendi "Engine running".')
        return

    r = subprocess.run(['docker', 'ps', '-a', '--format', '{{.Names}}\t{{.Status}}'], capture_output=True, text=True)
    stopped = [l.split('\t')[0] for l in r.stdout.strip().splitlines() if '\tExited' in l or '\tCreated' in l]
    project = ('dapa', 'orderer', 'peer0', 'couchdb_org', 'dev-peer')
    stopped = [n for n in stopped if any(k in n for k in project)]
    if stopped:
        log('--- container fermi ---')
        for name in stopped:
            st = subprocess.run(['docker', 'inspect', '-f', '{{.State.Status}} exit={{.State.ExitCode}} '
                                 'oom={{.State.OOMKilled}} err={{.State.Error}} fine={{.State.FinishedAt}}', name],
                                capture_output=True, text=True)
            log(f'## {name}: {st.stdout.strip()}')
            lg = subprocess.run(['docker', 'logs', '--tail', '25', name], capture_output=True, text=True)
            log(((lg.stdout or '') + (lg.stderr or '')).strip()[-3000:])
        if 'dapa_cli' in stopped:
            st = subprocess.run(['docker', 'start', 'dapa_cli'], capture_output=True, text=True)
            log(f'[INFO]   riavvio dapa_cli: {(st.stdout or st.stderr).strip()}')
            time.sleep(3)

    r = subprocess.run(['docker', 'exec', 'dapa_cli', 'peer', 'lifecycle', 'chaincode', 'querycommitted',
                        '-C', 'dapa-channel'], capture_output=True, text=True)
    log('--- chaincode installato ---')
    log((r.stdout or r.stderr).strip())

    height = merkle_height()
    log(f'--- alberi Merkle (altezza usata dalla demo: {height}) ---')
    for h in zkp.available_heights():
        res = fabric.query('GetTreeInfo', h)
        log(f'  altezza {h}: ' + (res.stdout.strip() if fabric.ok(res) else 'ERRORE ' + fabric.error_message(res)[-300:]))

    log('--- flusso completo ---')
    if not step(f'verification key altezza {height}', zkp.ensure_verification_key(height)):
        return
    try:
        pk = zkp.consortium_key()
        log('[OK]     chiave di soglia del consorzio presente (DKG concluso)')
    except RuntimeError as e:
        log(f'[ERRORE] chiave di soglia del consorzio: {e}')
        return

    sk, commitment = zkp.new_vehicle_secret()
    vid = f'Check_{int(time.time())}'
    if not step(f'registrazione {vid} (ManufA)', fabric.invoke('RegisterVehicle', vid, commitment, org='manufa')):
        return
    wallet.save(vid, sk)
    step('registrazione rifiutata a RSU (atteso ERRORE qui sotto)', fabric.invoke(
        'RegisterVehicle', vid + '_x', zkp.new_vehicle_secret()[1], org='rsu'))

    record = fabric.query_json('ReadVehicle', vid)
    mp = zkp.get_merkle_proof(height, record['leafIndex'])
    log(f'[OK]     percorso Merkle: foglia {record["leafIndex"]}, radice {mp["root"][:20]}...')

    message = f'DENM di controllo {vid}: frenata di emergenza'
    msg_ts = int(time.time())
    id_evento = zkp.event_id(message, msg_ts)
    t0 = time.perf_counter()
    try:
        proof = zkp.Prover().prove(height, sk, mp, id_evento, pk)
    except RuntimeError as e:
        log(f'[ERRORE] generazione prova ZoKrates: {e}')
        return
    log(f'[OK]     prova generata in {time.perf_counter() - t0:.1f} s')
    if not zkp.check_proof_matches(proof, sk, id_evento, mp, pk):
        log('[ERRORE] output della prova diversi da quelli attesi')
        return

    _, nul, root = zkp.public_inputs(proof)
    args = (json.dumps(proof), message, nul, root, msg_ts, height)
    if not step('VerifyProof (RSU)', fabric.invoke('VerifyProof', *args, org='rsu')):
        return
    step('replay della stessa prova (atteso ERRORE qui sotto)', fabric.invoke('VerifyProof', *args, org='rsu'))
    step('stessa prova su un altro messaggio (atteso ERRORE qui sotto)', fabric.invoke(
        'VerifyProof', json.dumps(proof), 'DENM: strada libera', nul, root, msg_ts, height, org='rsu'))
    rec = fabric.query_json('ReadAuthentication', nul)
    log(f'[{"OK" if rec.get("message") == message else "ERRORE"}]     messaggio registrato on-chain: "{rec.get("message")}"')

    log('--- accountability ---')
    tag = str(int(time.time()))
    rep, req = f'REP_{tag}', f'REQ_{tag}'
    step('testimone RSU #1', accountability.witness(rep, nul, 'falso allarme', rsu_user=1))
    step('reveal con un solo testimone (atteso ERRORE qui sotto)', accountability.request_reveal(req, rep))
    step('testimone RSU #2', accountability.witness(rep, nul, 'falso allarme', rsu_user=2))
    if not step('RequestReveal (Law Enforcement)', accountability.request_reveal(req, rep)):
        return
    validators = list(fabric.VALIDATOR_SHARE_INDEX)
    t0 = time.perf_counter()
    for v in validators[:3]:
        step(f'decifratura parziale {v}', accountability.submit_partial(req, v))
    step('FinalizeReveal', accountability.finalize(req))
    r = accountability.read_request(req)
    ok = r.get('status') == 'REVEALED' and r.get('revealedVehicle') == vid
    log(f'[{"OK" if ok else "ERRORE"}]     reveal: stato {r.get("status")}, veicolo {r.get("revealedVehicle")} '
        f'(atteso {vid}), {time.perf_counter() - t0:.1f} s per 3 contributi')

    step('revoca (Transport)', fabric.invoke('RevokeVehicle', vid, org='transport'))
    log('==== FINE ====')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        log('[ECCEZIONE]\n' + traceback.format_exc())
    if '--no-pause' not in sys.argv:
        input('\nPremi Invio per chiudere...')
