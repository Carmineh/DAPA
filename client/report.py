"""Genera docs/PERFORMANCE_REPORT.md dai dati grezzi di un'esecuzione di benchmark.py.

Ogni numero del report e' calcolato da results/<esecuzione>/samples.csv e
go_measures.json: nessun valore e' scritto a mano.

Uso:
    python report.py                               # ultima esecuzione in results/
    python report.py results/20261027_101500       # esecuzione indicata
    python report.py --labels bt250ms bt2s         # ultima esecuzione di ogni etichetta:
                                                   # la prima e' quella principale, le altre
                                                   # vengono confrontate (effetto del BatchTimeout)
"""
import csv
import glob
import json
import math
import os
import shutil
import statistics
import sys
from collections import defaultdict

from dapa.config import DOCS_DIR, PROJECT_ROOT

TARGETS = {
    'proof': 500.0,          # ms, generazione della prova
    'verify': 100.0,         # ms, verifica della prova
    'registration': 5000.0,  # ms, finalita' della registrazione
    'reveal': 10000.0,       # ms, dalla richiesta all'identita'
    'anonymity': 100,        # veicoli
    'storage': 500,          # byte per veicolo on-chain
}


# ---------------------------------------------------------------------------
# Statistiche
# ---------------------------------------------------------------------------

def percentile(values, p):
    s = sorted(values)
    if not s:
        return float('nan')
    k = (len(s) - 1) * p / 100
    lo, hi = math.floor(k), math.ceil(k)
    return s[lo] if lo == hi else s[lo] + (s[hi] - s[lo]) * (k - lo)


def stats(values):
    if not values:
        return None
    return {
        'n': len(values),
        'mean': statistics.fmean(values),
        'std': statistics.stdev(values) if len(values) > 1 else 0.0,
        'p50': percentile(values, 50),
        'p95': percentile(values, 95),
        'min': min(values),
        'max': max(values),
    }


def fmt(v, unit='ms', digits=1):
    if v is None or (isinstance(v, float) and math.isnan(v)):
        return 'n/d'
    if v == 0:
        return '0'
    if unit == 'ms' and v >= 1000:
        return f'{v / 1000:.2f} s'
    if unit == 'ms':
        if v >= 0.1:
            return f'{v:.{digits}f} ms'
        if v >= 0.001:
            return f'{v * 1000:.1f} µs'
        return f'{v * 1e6:.0f} ns'
    if unit == 'bytes':
        return f'{v / 1024:.1f} KB' if v >= 10240 else f'{int(v)} B'
    return f'{v:.{digits}f} {unit}'


def verdict(value, target, lower_is_better=True):
    if value is None:
        return 'n/d'
    ok = value <= target if lower_is_better else value >= target
    return 'raggiunto' if ok else 'NON raggiunto'


# ---------------------------------------------------------------------------
# Caricamento dati
# ---------------------------------------------------------------------------

def load(run_dir):
    samples = defaultdict(list)  # (metric, height) -> [valori]
    extras = defaultdict(list)   # (metric, height) -> [(run, valore, extra)]
    with open(os.path.join(run_dir, 'samples.csv'), encoding='utf-8') as f:
        for row in csv.DictReader(f):
            key = (row['metric'], row['height'])
            samples[key].append(float(row['value']))
            extras[key].append((row['run'], float(row['value']), row['extra']))
    with open(os.path.join(run_dir, 'meta.json'), encoding='utf-8') as f:
        meta = json.load(f)
    go = {}
    gp = os.path.join(run_dir, 'go_measures.json')
    if os.path.exists(gp):
        with open(gp, encoding='utf-8') as f:
            go = json.load(f)
    return samples, extras, meta, go


def s(samples, metric, height=''):
    return stats(samples.get((metric, str(height)), []))


# ---------------------------------------------------------------------------
# Grafici (facoltativi)
# ---------------------------------------------------------------------------

def charts(samples, extras, go, out_dir):
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
    except ImportError:
        return []
    files = []
    heights = sorted({int(h) for (m, h) in samples if m == 'proof_total' and h})

    if heights:
        fig, ax = plt.subplots(figsize=(6, 3.6))
        ax.boxplot([samples[('proof_total', str(h))] for h in heights], showfliers=False)
        ax.set_xticks(range(1, len(heights) + 1), [f'h = {h}' for h in heights])
        ax.axhline(TARGETS['proof'], linestyle='--', linewidth=1, color='gray', label='obiettivo (500 ms)')
        ax.set_ylim(bottom=0)
        ax.legend(loc='upper left', frameon=False)
        ax.set_ylabel('ms')
        ax.set_title('Generazione della prova (witness + prova)')
        fig.tight_layout()
        p = os.path.join(out_dir, 'fig_proof_by_height.png')
        fig.savefig(p, dpi=160)
        plt.close(fig)
        files.append(p)

    tps = sorted((int(r), v) for r, v, _ in extras.get(('throughput_tps', ''), []))
    if tps:
        fig, ax = plt.subplots(figsize=(6, 3.6))
        ax.plot([k for k, _ in tps], [v for _, v in tps], marker='o')
        ax.set_ylim(bottom=0)
        ax.set_xlabel('RSU concorrenti')
        ax.set_ylabel('autenticazioni / s')
        ax.set_title('Throughput di VerifyProof (con commit)')
        fig.tight_layout()
        p = os.path.join(out_dir, 'fig_throughput.png')
        fig.savefig(p, dpi=160)
        plt.close(fig)
        files.append(p)

    seq, par = samples.get(('reveal_sequential', ''), []), samples.get(('reveal_parallel', ''), [])
    if seq and par:
        fig, ax = plt.subplots(figsize=(6, 3.6))
        ax.boxplot([[v / 1000 for v in seq], [v / 1000 for v in par]], showfliers=False)
        ax.set_xticks([1, 2], ['sequenziale', 'parallelo'])
        ax.axhline(TARGETS['reveal'] / 1000, linestyle='--', linewidth=1, color='gray', label='obiettivo (10 s)')
        ax.set_ylim(bottom=0)
        ax.legend(loc='upper right', frameon=False)
        ax.set_ylabel('s')
        ax.set_title('Reveal a soglia (richiesta -> identita\')')
        fig.tight_layout()
        p = os.path.join(out_dir, 'fig_reveal.png')
        fig.savefig(p, dpi=160)
        plt.close(fig)
        files.append(p)
    return files


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def table(header, rows):
    out = ['| ' + ' | '.join(header) + ' |', '|' + '|'.join([' --- '] * len(header)) + '|']
    out += ['| ' + ' | '.join(str(c) for c in r) + ' |' for r in rows]
    return out


def stat_row(label, st, unit='ms'):
    if not st:
        return [label, 'n/d', '', '', '', '', '']
    return [label, st['n'], fmt(st['mean'], unit), fmt(st['std'], unit), fmt(st['p50'], unit),
            fmt(st['p95'], unit), f"{fmt(st['min'], unit)} – {fmt(st['max'], unit)}"]


def comparison(runs):
    """Tabella di confronto tra esecuzioni (es. BatchTimeout diversi)."""
    L = ['## Effetto del BatchTimeout dell\'orderer', '',
         'Stesso benchmark eseguito con configurazioni diverse della rete: il `BatchTimeout` è il tempo '
         'massimo che l\'orderer attende prima di chiudere un blocco (default di Fabric: 2 s). Valori in mediana (p50).', '']
    loaded = []
    for d in runs:
        smp, ext, meta, go = load(d)
        loaded.append((meta.get('batch_timeout', os.path.basename(d)), smp, ext))

    def p50(smp, metric, h=''):
        st = s(smp, metric, h)
        return fmt(st['p50']) if st else 'n/d'

    def max_tps(ext):
        v = [x for _, x, _ in ext.get(('throughput_tps', ''), [])]
        return f'{max(v):.2f}' if v else 'n/d'

    rows = [
        ['Registrazione singola (fino al commit)'] + [p50(m, 'registration_single') for _, m, _ in loaded],
        ['Verifica con commit (h = 16)'] + [p50(m, 'verify_fabric_invoke', 16) for _, m, _ in loaded],
        ['Verifica senza commit, query (h = 16)'] + [p50(m, 'verify_fabric_query', 16) for _, m, _ in loaded],
        ['Reveal, contributi in sequenza'] + [p50(m, 'reveal_sequential') for _, m, _ in loaded],
        ['Reveal, contributi in parallelo'] + [p50(m, 'reveal_parallel') for _, m, _ in loaded],
        ['Throughput massimo (autenticazioni/s)'] + [max_tps(e) for _, _, e in loaded],
    ]
    L += table(['Misura'] + [f'BatchTimeout {bt}' for bt, _, _ in loaded], rows)
    L.append('')
    L.append('Le misure che non passano dal consenso (generazione e verifica crittografica della prova) non '
             'dipendono da questo parametro.')
    L.append('')
    return L


def latest_with_label(label):
    runs = sorted(d for d in glob.glob(os.path.join(PROJECT_ROOT, 'results', f'2*_{label}'))
                  if os.path.exists(os.path.join(d, 'samples.csv')))
    if not runs:
        raise SystemExit(f'Nessuna esecuzione con etichetta {label} in results/')
    return runs[-1]


def generate(run_dir=None, compare_dirs=None):
    if run_dir is None:
        runs = sorted(glob.glob(os.path.join(PROJECT_ROOT, 'results', '2*')))
        if not runs:
            raise SystemExit('Nessuna esecuzione trovata in results/')
        run_dir = runs[-1]
    samples, extras, meta, go = load(run_dir)
    gs = {k: stats(v) for k, v in go.get('samples_ms', {}).items()}
    storage = go.get('storage_bytes', {})
    heights = sorted({int(h) for (m, h) in samples if m == 'proof_total' and h})
    main_h = 16 if 16 in heights else (heights[0] if heights else '')
    figs = charts(samples, extras, go, run_dir)

    L = []
    L.append('# Valutazione delle prestazioni di DAPA')
    L.append('')
    L.append(f"Report generato automaticamente da `client/report.py` a partire dai dati grezzi in "
             f"`results/{os.path.basename(run_dir)}/` (`samples.csv`, `go_measures.json`, `meta.json`). "
             f"Esecuzione: {meta.get('mode')}, avviata {meta.get('started')}, durata {meta.get('duration_min', 'n/d')} min, "
             f"commit `{meta.get('git_commit')}`.")
    L.append('')
    L.append('## Ambiente di misura')
    L.append('')
    host = meta.get('host', {})
    L += table(['Voce', 'Valore'], [
        ['Sistema', host.get('platform')],
        ['CPU logiche (host)', host.get('cpu_count')],
        ['Docker', f"{meta.get('docker')} — {meta.get('docker_resources')}"],
        ['Python (client)', host.get('python')],
        ['Go (misure crittografiche)', f"{go.get('env', {}).get('go')} ({go.get('env', {}).get('cpus')} CPU visibili)"],
        ['Rete Fabric', '4 organizzazioni, 1 peer ciascuna, 1 orderer Raft, CouchDB, endorsement 3 peer'],
        ['BatchTimeout dell\'orderer', meta.get('batch_timeout', 'n/d')],
    ])
    L.append('')
    L.append('Tutte le componenti (rete Fabric, ZoKrates, client) girano sullo stesso PC: '
             'le latenze di rete tra i nodi sono quelle della rete Docker locale.')
    L.append('')

    # --- Target -------------------------------------------------------------
    L.append('## Risultati rispetto agli obiettivi della proposta')
    L.append('')
    pt = s(samples, 'proof_total', main_h)
    ov = s(samples, 'docker_exec_overhead')
    vg = gs.get('dapa_verify_groth16')
    vq = s(samples, 'verify_fabric_query', main_h)
    rg = s(samples, 'registration_single')
    rs, rp = s(samples, 'reveal_sequential'), s(samples, 'reveal_parallel')
    anon = s(samples, 'anonymity_set', main_h)
    succ = samples.get(('reveal_success', ''), [])
    rows = [
        [f'Generazione della prova (PC, h = {main_h}), media', '< 500 ms',
         fmt(pt['mean']) if pt else 'n/d', verdict(pt['mean'] if pt else None, TARGETS['proof'])],
        ['Verifica della prova (Groth16 pura, Go), media', '< 100 ms',
         fmt(vg['mean'], digits=2) if vg else 'n/d', verdict(vg['mean'] if vg else None, TARGETS['verify'])],
        [f'Verifica tramite Fabric (query, h = {main_h}), media', '< 100 ms',
         fmt(vq['mean']) if vq else 'n/d', verdict(vq['mean'] if vq else None, TARGETS['verify'])],
        ['Finalità della registrazione, p95', '< 5 s',
         fmt(rg['p95']) if rg else 'n/d', verdict(rg['p95'] if rg else None, TARGETS['registration'])],
        ['Reveal (richiesta -> identità), sequenziale, p95', '< 10 s',
         fmt(rs['p95']) if rs else 'n/d', verdict(rs['p95'] if rs else None, TARGETS['reveal'])],
        ['Reveal (richiesta -> identità), parallelo, p95', '< 10 s',
         fmt(rp['p95']) if rp else 'n/d', verdict(rp['p95'] if rp else None, TARGETS['reveal'])],
        ['Anonymity set al momento delle prove', '≥ 100 veicoli',
         f"{int(anon['mean'])} veicoli" if anon else 'n/d',
         verdict(anon['mean'] if anon else None, TARGETS['anonymity'], lower_is_better=False)],
        ['Storage on-chain per veicolo (1 albero, h = 16)', '< 500 B',
         fmt(storage.get('register_vehicle_1_tree_16'), 'bytes'),
         verdict(storage.get('register_vehicle_1_tree_16'), TARGETS['storage'])],
        ['Tasso di accountability (reveal riusciti)', '100 %',
         f"{100 * sum(succ) / len(succ):.0f} % ({int(sum(succ))}/{len(succ)})" if succ else 'n/d',
         verdict(sum(succ) / len(succ) * 100 if succ else None, 100, lower_is_better=False)],
    ]
    L += table(['Metrica', 'Obiettivo', 'Misurato', 'Esito'], rows)
    L.append('')
    if pt and ov:
        L.append(f"La generazione della prova è misurata come tempo osservato dal client e include "
                 f"l'avvio del comando nel container ZoKrates (`docker exec`), il cui costo medio misurato è "
                 f"{fmt(ov['mean'])} per comando (2 comandi per prova: witness e prova). "
                 f"Al netto di questo costo la prova richiede in media {fmt(pt['mean'] - 2 * ov['mean'])}.")
        L.append('')
    vgf = s(samples, 'verify_fabric_query', main_h)
    if vgf and vg:
        L.append(f"La verifica tramite Fabric (query) misura il percorso completo visto dalla RSU: avvio del client "
                 f"`peer` nel container CLI (`docker exec`), endorsement sul peer, esecuzione del chaincode con tutti i "
                 f"controlli (legame degli input, radice, chiave del consorzio, nullifier) e la verifica Groth16, che da sola "
                 f"costa in media {fmt(vg['mean'], digits=2)}. La differenza è quindi dovuta all'infrastruttura del prototipo, "
                 f"non alla crittografia.")
        L.append('')
    if storage:
        L.append(f"Lo storage per veicolo comprende il record del veicolo ({fmt(storage.get('vehicle_record_only'), 'bytes')}), "
                 f"l'indice del commitment e i nodi dell'albero Merkle aggiornati dall'inserimento "
                 f"(un nodo per livello, più metadati e la nuova radice). Con i tre alberi del prototipo "
                 f"(h = 8, 16, 24) una registrazione scrive {fmt(storage.get('register_vehicle_3_trees_8_16_24'), 'bytes')}.")
        L.append('')

    # --- Prova per altezza ------------------------------------------------------
    L.append('## Prova a conoscenza zero per altezza dell\'albero')
    L.append('')
    rows = []
    for h in heights:
        c = s(samples, 'circuit_constraints', h)
        pk_ = s(samples, 'proving_key_size', h)
        w, g, t = s(samples, 'witness', h), s(samples, 'proof_generation', h), s(samples, 'proof_total', h)
        rows.append([h, f"{2 ** h:,}".replace(',', '.'), int(c['mean']) if c else 'n/d',
                     fmt(pk_['mean'], 'bytes') if pk_ else 'n/d',
                     fmt(w['mean']) if w else 'n/d', fmt(g['mean']) if g else 'n/d',
                     fmt(t['mean']) if t else 'n/d', fmt(t['p95']) if t else 'n/d', t['n'] if t else 0])
    L += table(['Altezza', 'Capacità', 'Vincoli', 'Proving key', 'Witness (media)', 'Prova (media)',
                'Totale (media)', 'Totale (p95)', 'n'], rows)
    L.append('')
    sz = s(samples, 'proof_json_size', main_h)
    L.append(f"Dimensione della prova: {storage.get('groth16_proof_binary', 'n/d')} B in forma binaria "
             f"(3 punti di curva), {fmt(sz['mean'], 'bytes') if sz else 'n/d'} come JSON con gli 8 input pubblici.")
    L.append('')
    for fpath in figs:
        if 'proof' in fpath:
            L.append(f'![Generazione della prova](figures/{os.path.basename(fpath)})')
            L.append('')

    # --- Dettaglio statistiche ---------------------------------------------------
    L.append('## Dettaglio delle misure')
    L.append('')
    hdr = ['Misura', 'n', 'Media', 'Dev. std', 'p50', 'p95', 'Min – Max']
    rows = [
        stat_row('Verifica Groth16 pura (Go)', vg),
        stat_row(f'Verifica tramite Fabric, query (h = {main_h})', vq),
        stat_row(f'Verifica tramite Fabric, invoke con commit (h = {main_h})', s(samples, 'verify_fabric_invoke', main_h)),
        stat_row(f'Lettura del percorso Merkle dal ledger (h = {main_h})', s(samples, 'merkle_path_query', main_h)),
        stat_row('Registrazione singola (fino al commit)', rg),
        stat_row('Registrazione in batch da 10 (fino al commit)', s(samples, 'registration_batch10')),
        stat_row('Firma dei 2 testimoni di misconduct', s(samples, 'misconduct_witnesses')),
        stat_row('Reveal, contributi in sequenza', rs),
        stat_row('Reveal, contributi in parallelo', rp),
        stat_row('Decifratura parziale di un validatore (Go)', gs.get('dapa_partial_decrypt')),
        stat_row('Combinazione dei contributi del reveal (Go)', gs.get('dapa_reveal_combine')),
        stat_row('Poseidon a 2 input (Go)', gs.get('poseidon2')),
        stat_row('Overhead di `docker exec`', ov),
    ]
    L += table(hdr, rows)
    L.append('')
    for fpath in figs:
        if 'reveal' in fpath:
            L.append(f'![Reveal](figures/{os.path.basename(fpath)})')
            L.append('')

    # --- Throughput -------------------------------------------------------------
    tps = sorted((int(r), v, e) for r, v, e in extras.get(('throughput_tps', ''), []))
    if tps:
        L.append('## Throughput delle autenticazioni')
        L.append('')
        rows = []
        lat = defaultdict(list)
        for r, v, e in extras.get(('throughput_latency', ''), []):
            lat[int(r)].append(v)
        for k, v, e in tps:
            st = stats(lat.get(k, []))
            rows.append([k, f'{v:.2f}', e, fmt(st['mean']) if st else 'n/d', fmt(st['p95']) if st else 'n/d'])
        L += table(['RSU concorrenti', 'Autenticazioni/s', 'Esito', 'Latenza media', 'Latenza p95'], rows)
        L.append('')
        L.append('Ogni autenticazione è una transazione `VerifyProof` completa (endorsement su 3 peer, ordering, commit).')
        L.append('')
        for fpath in figs:
            if 'throughput' in fpath:
                L.append(f'![Throughput](figures/{os.path.basename(fpath)})')
                L.append('')

    # --- Storage ------------------------------------------------------------------
    if storage:
        L.append('## Occupazione del World State')
        L.append('')
        L += table(['Operazione', 'Byte scritti (chiavi + valori)'], [
            ['Registrazione, 1 albero (h = 16)', fmt(storage.get('register_vehicle_1_tree_16'), 'bytes')],
            ['Registrazione, 3 alberi (h = 8, 16, 24)', fmt(storage.get('register_vehicle_3_trees_8_16_24'), 'bytes')],
            ['di cui record del veicolo', fmt(storage.get('vehicle_record_only'), 'bytes')],
            ['Autenticazione (nullifier, messaggio, cifratura)', fmt(storage.get('authentication_record'), 'bytes')],
            ['Report di misconduct + reveal completo', fmt(storage.get('misconduct_and_reveal'), 'bytes')],
        ])
        L.append('')
        L.append('Misurati sul World State (differenza prima/dopo l\'operazione); non includono '
                 'l\'overhead dei blocchi e delle transazioni nel ledger.')
        L.append('')

    # --- Baseline TA ----------------------------------------------------------------
    if gs.get('baseline_rsu_verify'):
        L.append('## Confronto con una baseline basata su Trusted Authority')
        L.append('')
        L.append('Baseline minima implementata e misurata nello stesso ambiente (Go, ECDSA P-256): '
                 'la TA firma un certificato di pseudonimo, il veicolo firma il messaggio con la chiave di '
                 'pseudonimo, la RSU verifica certificato e firma e controlla la lista di revoca; il reveal è '
                 'una ricerca nel database della TA.')
        L.append('')
        b = gs
        L += table(['Operazione', 'Baseline TA', 'DAPA'], [
            ['Lato veicolo, per messaggio', f"{fmt(b['baseline_vehicle_sign']['mean'], digits=3)} (firma ECDSA)",
             f"{fmt(pt['mean']) if pt else 'n/d'} (prova Groth16, h = {main_h})"],
            ['Verifica crittografica lato RSU', f"{fmt(b['baseline_rsu_verify']['mean'], digits=3)} (2 verifiche ECDSA + CRL)",
             f"{fmt(vg['mean'], digits=2) if vg else 'n/d'} (Groth16)"],
            ['Reveal dell\'identità', f"{fmt(b['baseline_ta_reveal_lookup']['mean'], digits=4)} (lookup della TA)",
             f"{fmt(rp['mean']) if rp else 'n/d'} (soglia 3 su 4, contributi in parallelo, su Fabric)"],
            ['Chi può de-anonimizzare', 'la sola TA, in qualunque momento', '3 validatori su 4, solo dopo un report con 2 testimoni'],
            ['Collegabilità dei messaggi', 'messaggi con lo stesso pseudonimo collegabili', 'nullifier diverso per ogni messaggio'],
            ['Punto singolo di fiducia', 'sì (TA)', 'no (consorzio)'],
        ])
        L.append('')

    # --- Ablazioni --------------------------------------------------------------------
    L.append('## Ablazioni (analisi qualitativa)')
    L.append('')
    L.append('- **DAPA senza ZKP**: il veicolo firmerebbe con una chiave pubblica fissa; il costo coincide con '
             'quello della baseline, ma tutti i messaggi dello stesso veicolo diventano collegabili e '
             'l\'anonimato si perde.')
    L.append('- **DAPA senza soglia**: un solo validatore deterrebbe la chiave di decifratura; il reveal '
             'richiederebbe un solo contributo, ma quel validatore potrebbe de-anonimizzare chiunque da solo, '
             'reintroducendo una Trusted Authority.')
    L.append('')

    if compare_dirs:
        L += comparison([run_dir] + list(compare_dirs))

    L.append('## Riproducibilità')
    L.append('')
    L.append('```')
    L.append('benchmark.bat                  # entrambe le configurazioni del BatchTimeout + report')
    L.append('benchmark_quick.bat            # prova rapida della pipeline')
    L.append('cd client')
    L.append('python report.py --labels bt250ms bt2s   # rigenera questo report dai dati grezzi')
    L.append('```')
    L.append('')

    text = '\n'.join(L) + '\n'
    os.makedirs(os.path.join(DOCS_DIR, 'figures'), exist_ok=True)
    for fpath in figs:
        shutil.copy(fpath, os.path.join(DOCS_DIR, 'figures', os.path.basename(fpath)))
    out = os.path.join(DOCS_DIR, 'PERFORMANCE_REPORT.md')
    with open(out, 'w', encoding='utf-8') as f:
        f.write(text)
    return out


if __name__ == '__main__':
    argv = sys.argv[1:]
    if argv[:1] == ['--labels']:
        dirs = [latest_with_label(lb) for lb in argv[1:]]
        print(generate(dirs[0], dirs[1:]))
    else:
        print(generate(argv[0] if argv else None))
