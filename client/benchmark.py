"""Benchmark del prototipo DAPA (punto 4: valutazione).

Ogni misura viene ripetuta piu' volte e salvata come dato grezzo in
results/<data_ora>/samples.csv; il report (docs/PERFORMANCE_REPORT.md) viene
generato SOLO da questi dati da report.py, senza numeri scritti a mano.

Uso:
    python benchmark.py --quick             # poche ripetizioni: verifica che tutto funzioni (~5 min)
    python benchmark.py --label bt250ms     # esecuzione completa (~1-1,5 ore), con un'etichetta
    (benchmark.bat esegue le due configurazioni del BatchTimeout e il confronto)

Prerequisiti: rete avviata con startup.bat (alberi, verification key, DKG).
"""
import argparse
import concurrent.futures as cf
import csv
import json
import os
import platform
import secrets
import subprocess
import sys
import re
import time

from dapa import accountability, fabric, zkp
from dapa.config import PROJECT_ROOT

HEIGHTS = [8, 16, 24]

FULL = {
    'proof_runs': {8: 300, 16: 1000, 24: 300},  # prove ZoKrates per altezza
    'verify_runs': 100,                          # verifiche su Fabric per altezza (query + invoke)
    'registration_runs': 100,                    # registrazioni singole
    'anonymity_set': 100,                        # veicoli pre-registrati (batch da 10)
    'reveal_runs': 30,                           # reveal sequenziali e altrettanti paralleli
    'throughput_clients': [1, 4, 8, 16],         # RSU concorrenti
    'throughput_tx_per_client': 5,
    'exec_overhead_runs': 100,
    'go_iterations': 1000,
}
QUICK = {
    'proof_runs': {8: 3, 16: 5, 24: 3},
    'verify_runs': 3,
    'registration_runs': 3,
    'anonymity_set': 20,
    'reveal_runs': 2,
    'throughput_clients': [1, 4],
    'throughput_tx_per_client': 2,
    'exec_overhead_runs': 5,
    'go_iterations': 50,
}


class Recorder:
    """Salva ogni campione in samples.csv (metric, height, run, value, unit, extra)."""

    def __init__(self, out_dir):
        self.path = os.path.join(out_dir, 'samples.csv')
        self.f = open(self.path, 'w', newline='', encoding='utf-8')
        self.w = csv.writer(self.f)
        self.w.writerow(['metric', 'height', 'run', 'value', 'unit', 'extra'])

    def add(self, metric, value, unit='ms', height='', run='', extra=''):
        self.w.writerow([metric, height, run, f'{value:.6f}', unit, extra])
        self.f.flush()

    def close(self):
        self.f.close()


def ms_since(t0):
    return (time.perf_counter() - t0) * 1000


def must(res, what):
    if not fabric.ok(res):
        raise RuntimeError(f'{what}: {fabric.error_message(res)[-500:]}')
    return res


def log(msg):
    print(msg, flush=True)


# ---------------------------------------------------------------------------
# Fasi
# ---------------------------------------------------------------------------

def batch_timeout():
    """BatchTimeout dell'orderer letto da network/configtx.yaml (usato per generare la rete)."""
    with open(os.path.join(PROJECT_ROOT, 'network', 'configtx.yaml'), encoding='utf-8') as f:
        m = re.search(r'^\s*BatchTimeout:\s*(\S+)', f.read(), re.MULTILINE)
    return m.group(1) if m else '2s (default)'


def environment(out_dir, cfg, quick, label):
    def run(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.strip()
        except Exception as e:  # noqa: BLE001
            return f'n/d ({e})'
    meta = {
        'started': time.strftime('%Y-%m-%d %H:%M:%S'),
        'mode': 'quick' if quick else 'full',
        'label': label,
        'batch_timeout': batch_timeout(),
        'config': {k: (v if not isinstance(v, dict) else {str(a): b for a, b in v.items()}) for k, v in cfg.items()},
        'host': {'platform': platform.platform(), 'processor': platform.processor(),
                 'cpu_count': os.cpu_count(), 'python': sys.version.split()[0]},
        'docker': run(['docker', 'version', '--format', '{{.Server.Version}}']),
        'docker_resources': run(['docker', 'info', '--format', '{{.NCPU}} CPU, {{.MemTotal}} byte RAM']),
        'git_commit': run(['git', '-C', PROJECT_ROOT, 'rev-parse', '--short', 'HEAD']),
    }
    with open(os.path.join(out_dir, 'meta.json'), 'w', encoding='utf-8') as f:
        json.dump(meta, f, indent=2)
    log(f"[env] {meta['host']['platform']} | Docker {meta['docker']} ({meta['docker_resources']})")


def circuit_info(rec, prover):
    for h in HEIGHTS:
        d = os.path.join(PROJECT_ROOT, 'circuits', f'height_{h}')
        rec.add('circuit_constraints', prover.constraints(h) or 0, 'count', h)
        for name, fname in (('proving_key_size', 'proving.key'), ('circuit_size', 'out'),
                            ('verification_key_size', 'verification.key')):
            rec.add(name, os.path.getsize(os.path.join(d, fname)), 'bytes', h)
    log('[circuiti] vincoli e dimensioni registrati')


def exec_overhead(rec, prover, cfg):
    for i in range(cfg['exec_overhead_runs']):
        t0 = time.perf_counter()
        prover.exec_overhead()
        rec.add('docker_exec_overhead', ms_since(t0), run=i)
    log(f"[docker] overhead di docker exec misurato ({cfg['exec_overhead_runs']} volte)")


def anonymity_set(rec, cfg, vehicles):
    """Pre-registrazione in batch: popola gli alberi (anonymity set)."""
    total = cfg['anonymity_set']
    for b in range(0, total, 10):
        batch, secrets_ = [], []
        for i in range(min(10, total - b)):
            sk, commitment = zkp.new_vehicle_secret()
            vid = f'Anon_{b + i:04d}_{secrets.token_hex(2)}'
            batch.append({'idVeicolo': vid, 'pkCommitment': commitment})
            secrets_.append((vid, sk))
        t0 = time.perf_counter()
        must(fabric.invoke('RegisterVehiclesBatch', json.dumps(batch), org='manufa'), 'registrazione batch')
        rec.add('registration_batch10', ms_since(t0), run=b // 10, extra=len(batch))
        vehicles.extend(secrets_)
    log(f'[registrazione] {total} veicoli pre-registrati in batch da 10')


def registrations(rec, cfg, vehicles):
    for i in range(cfg['registration_runs']):
        sk, commitment = zkp.new_vehicle_secret()
        vid = f'Bench_{i:04d}_{secrets.token_hex(2)}'
        t0 = time.perf_counter()
        must(fabric.invoke('RegisterVehicle', vid, commitment, org='manufa'), 'registrazione')
        rec.add('registration_single', ms_since(t0), run=i)
        vehicles.append((vid, sk))
    log(f"[registrazione] {cfg['registration_runs']} registrazioni singole")


_leaf_cache = {}


def leaf_index(vid):
    if vid not in _leaf_cache:
        _leaf_cache[vid] = fabric.query_json('ReadVehicle', vid)['leafIndex']
    return _leaf_cache[vid]


def make_proof(rec, prover, h, vid, sk, pk, run, record=True):
    """Percorso Merkle dal ledger + witness + prova, ciascuno misurato."""
    t0 = time.perf_counter()
    mp = zkp.get_merkle_proof(h, leaf_index(vid))
    t_path = ms_since(t0)
    message = f'DENM benchmark {vid} #{run}: frenata di emergenza'
    ts = int(time.time())
    ev = zkp.event_id(message, ts)
    t0 = time.perf_counter()
    prover.compute_witness(h, sk, mp, ev, pk)
    t_wit = ms_since(t0)
    t0 = time.perf_counter()
    proof = prover.generate_proof(h)
    t_proof = ms_since(t0)
    if not zkp.check_proof_matches(proof, sk, ev, mp, pk):
        raise RuntimeError('output della prova diversi da quelli attesi')
    if record:
        rec.add('merkle_path_query', t_path, height=h, run=run)
        rec.add('witness', t_wit, height=h, run=run)
        rec.add('proof_generation', t_proof, height=h, run=run)
        rec.add('proof_total', t_wit + t_proof, height=h, run=run)
    _, nul, root = zkp.public_inputs(proof)
    return (json.dumps(proof), message, nul, root, ts, h), proof


def proofs_and_verification(rec, prover, cfg, vehicles, pk):
    for h in HEIGHTS:
        n = cfg['proof_runs'][h]
        anon = fabric.query_json('GetTreeInfo', h)['nextIndex']
        rec.add('anonymity_set', anon, 'count', h)
        for i in range(n):
            vid, sk = vehicles[i % len(vehicles)]
            args, _ = make_proof(rec, prover, h, vid, sk, pk, i)
            if i == 0:
                rec.add('proof_json_size', len(args[0].encode()), 'bytes', h)
            if i < cfg['verify_runs']:
                t0 = time.perf_counter()
                must(fabric.query('VerifyProof', *args, org='rsu'), 'verifica (query)')
                rec.add('verify_fabric_query', ms_since(t0), height=h, run=i)
                t0 = time.perf_counter()
                must(fabric.invoke('VerifyProof', *args, org='rsu'), 'verifica (invoke)')
                rec.add('verify_fabric_invoke', ms_since(t0), height=h, run=i)
            if (i + 1) % 50 == 0 or i + 1 == n:
                log(f'[prove] altezza {h}: {i + 1}/{n}')


def reveals(rec, prover, cfg, vehicles, pk):
    validators = list(fabric.VALIDATOR_SHARE_INDEX)[:3]
    for i in range(cfg['reveal_runs'] * 2):
        mode = 'sequential' if i % 2 == 0 else 'parallel'
        vid, sk = vehicles[i % len(vehicles)]
        args, _ = make_proof(rec, prover, 16, vid, sk, pk, f'rev{i}', record=False)
        must(fabric.invoke('VerifyProof', *args, org='rsu'), 'verifica')
        nul = args[2]
        tag = secrets.token_hex(3)
        rep, req = f'BREP_{tag}', f'BREQ_{tag}'
        t0 = time.perf_counter()
        must(accountability.witness(rep, nul, 'benchmark', rsu_user=1), 'testimone 1')
        must(accountability.witness(rep, nul, 'benchmark', rsu_user=2), 'testimone 2')
        t_witness = ms_since(t0)
        t0 = time.perf_counter()
        must(accountability.request_reveal(req, rep), 'richiesta reveal')
        if mode == 'sequential':
            for v in validators:
                must(accountability.submit_partial(req, v), f'decifratura {v}')
        else:
            with cf.ThreadPoolExecutor(len(validators)) as ex:
                for res in ex.map(lambda v: accountability.submit_partial(req, v), validators):
                    must(res, 'decifratura parziale')
        must(accountability.finalize(req), 'finalizzazione del reveal')
        t_reveal = ms_since(t0)
        r = accountability.read_request(req)
        ok = r.get('status') == 'REVEALED' and r.get('revealedVehicle') == vid
        rec.add(f'reveal_{mode}', t_reveal, run=i, extra='ok' if ok else f"ERRORE:{r.get('status')}")
        rec.add('misconduct_witnesses', t_witness, run=i)
        rec.add('reveal_success', 1 if ok else 0, 'bool', run=i, extra=mode)
    log(f"[reveal] {cfg['reveal_runs']} sequenziali + {cfg['reveal_runs']} paralleli")


def throughput(rec, prover, cfg, vehicles, pk):
    m = cfg['throughput_tx_per_client']
    for k in cfg['throughput_clients']:
        jobs = []
        for j in range(k * m):  # prove preparate subito prima (timestamp freschi)
            vid, sk = vehicles[j % len(vehicles)]
            args, _ = make_proof(rec, prover, 16, vid, sk, pk, f'tp{k}_{j}', record=False)
            jobs.append(args)
        per_client = [jobs[c * m:(c + 1) * m] for c in range(k)]

        def client(job_list):
            lat = []
            for job in job_list:
                t0 = time.perf_counter()
                res = fabric.invoke('VerifyProof', *job, org='rsu')
                lat.append((ms_since(t0), fabric.ok(res)))
            return lat

        t0 = time.perf_counter()
        with cf.ThreadPoolExecutor(k) as ex:
            results = [x for lst in ex.map(client, per_client) for x in lst]
        wall = time.perf_counter() - t0
        ok = sum(1 for _, s in results if s)
        rec.add('throughput_tps', ok / wall, 'tx/s', run=k, extra=f'{ok}/{len(results)} riuscite')
        for lat, s in results:
            rec.add('throughput_latency', lat, run=k, extra='ok' if s else 'errore')
        log(f'[throughput] {k} client: {ok / wall:.2f} tx/s ({ok}/{len(results)} riuscite)')


def go_measures(out_dir, cfg):
    """Misure Go (verifica pura, baseline TA, storage) nel container fabric-ccenv."""
    cc = os.path.join(PROJECT_ROOT, 'chaincode')
    cmd = ['docker', 'run', '--rm', '-v', f'{cc}:/src', '-v', f'{out_dir}:/results', '-w', '/src',
           '-e', 'DAPA_MEASURE=1', '-e', f"DAPA_MEASURE_N={cfg['go_iterations']}",
           '-e', 'DAPA_MEASURE_OUT=/results/go_measures.json',
           'hyperledger/fabric-ccenv:2.4', 'go', 'test', '-run', 'TestMeasure', '-count=1', '.']
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f'misure Go fallite: {res.stdout[-1500:]}{res.stderr[-1500:]}')
    log('[go] verifica Groth16 pura, baseline TA e storage misurati')


# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--quick', action='store_true', help='poche ripetizioni, per verificare la pipeline')
    ap.add_argument('--label', default='', help='etichetta della configurazione (es. bt2s, bt250ms)')
    args = ap.parse_args()
    cfg = QUICK if args.quick else FULL

    suffix = (f'_{args.label}' if args.label else '') + ('_quick' if args.quick else '')
    out_dir = os.path.join(PROJECT_ROOT, 'results', time.strftime('%Y%m%d_%H%M%S') + suffix)
    os.makedirs(out_dir, exist_ok=True)
    log(f'=== DAPA benchmark ({"quick" if args.quick else "completo"}) -> {out_dir}')
    environment(out_dir, cfg, args.quick, args.label)

    pk = zkp.consortium_key()
    rec = Recorder(out_dir)
    vehicles = []
    t_start = time.perf_counter()
    try:
        go_measures(out_dir, cfg)
        with zkp.Prover(persistent=True, name='dapa_bench_zokrates') as prover:
            circuit_info(rec, prover)
            exec_overhead(rec, prover, cfg)
            anonymity_set(rec, cfg, vehicles)
            registrations(rec, cfg, vehicles)
            proofs_and_verification(rec, prover, cfg, vehicles, pk)
            reveals(rec, prover, cfg, vehicles, pk)
            throughput(rec, prover, cfg, vehicles, pk)
    finally:
        rec.close()
        with open(os.path.join(out_dir, 'meta.json'), 'r+', encoding='utf-8') as f:
            meta = json.load(f)
            meta['finished'] = time.strftime('%Y-%m-%d %H:%M:%S')
            meta['duration_min'] = round((time.perf_counter() - t_start) / 60, 1)
            f.seek(0)
            json.dump(meta, f, indent=2)
            f.truncate()

    import report
    path = report.generate(out_dir)
    log(f'=== Fine. Dati grezzi in {out_dir}, report in {path}')


if __name__ == '__main__':
    main()
