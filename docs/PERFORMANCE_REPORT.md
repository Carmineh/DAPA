# Valutazione delle prestazioni di DAPA

Report generato automaticamente da `client/report.py` a partire dai dati grezzi in `results/20261028_121300_bt250ms/` (`samples.csv`, `go_measures.json`, `meta.json`). Esecuzione: full, avviata 2026-10-28 12:13:00, durata 71.5 min, commit `c33ad97`.

## Ambiente di misura

| Voce | Valore |
| --- | --- |
| Sistema | Windows-11-10.0.26300-SP0 |
| CPU logiche (host) | 12 |
| Docker | 28.4.0 — 12 CPU, 8175939584 byte RAM |
| Python (client) | 3.12.5 |
| Go (misure crittografiche) | go1.18.10 (12 CPU visibili) |
| Rete Fabric | 4 organizzazioni, 1 peer ciascuna, 1 orderer Raft, CouchDB, endorsement 3 peer |
| BatchTimeout dell'orderer | 250ms |

Tutte le componenti (rete Fabric, ZoKrates, client) girano sullo stesso PC: le latenze di rete tra i nodi sono quelle della rete Docker locale.

## Risultati rispetto agli obiettivi della proposta

| Metrica | Obiettivo | Misurato | Esito |
| --- | --- | --- | --- |
| Generazione della prova (PC, h = 16), media | < 500 ms | 1.73 s | NON raggiunto |
| Verifica della prova (Groth16 pura, Go), media | < 100 ms | 3.61 ms | raggiunto |
| Verifica tramite Fabric (query, h = 16), media | < 100 ms | 241.1 ms | NON raggiunto |
| Finalità della registrazione, p95 | < 5 s | 991.7 ms | raggiunto |
| Reveal (richiesta -> identità), sequenziale, p95 | < 10 s | 4.30 s | raggiunto |
| Reveal (richiesta -> identità), parallelo, p95 | < 10 s | 2.46 s | raggiunto |
| Anonymity set al momento delle prove | ≥ 100 veicoli | 201 veicoli | raggiunto |
| Storage on-chain per veicolo (1 albero, h = 16) | < 500 B | 2325 B | NON raggiunto |
| Tasso di accountability (reveal riusciti) | 100 % | 100 % (60/60) | raggiunto |

La generazione della prova è misurata come tempo osservato dal client e include l'avvio del comando nel container ZoKrates (`docker exec`), il cui costo medio misurato è 93.9 ms per comando (2 comandi per prova: witness e prova). Al netto di questo costo la prova richiede in media 1.54 s.

La verifica tramite Fabric (query) misura il percorso completo visto dalla RSU: avvio del client `peer` nel container CLI (`docker exec`), endorsement sul peer, esecuzione del chaincode con tutti i controlli (legame degli input, radice, chiave del consorzio, nullifier) e la verifica Groth16, che da sola costa in media 3.61 ms. La differenza è quindi dovuta all'infrastruttura del prototipo, non alla crittografia.

Lo storage per veicolo comprende il record del veicolo (221 B), l'indice del commitment e i nodi dell'albero Merkle aggiornati dall'inserimento (un nodo per livello, più metadati e la nuova radice). Con i tre alberi del prototipo (h = 8, 16, 24) una registrazione scrive 6270 B.

## Prova a conoscenza zero per altezza dell'albero

| Altezza | Capacità | Vincoli | Proving key | Witness (media) | Prova (media) | Totale (media) | Totale (p95) | n |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 8 | 256 | 19091 | 8017.9 KB | 469.5 ms | 973.8 ms | 1.44 s | 1.68 s | 300 |
| 16 | 65.536 | 22955 | 9227.9 KB | 590.2 ms | 1.14 s | 1.73 s | 2.16 s | 1000 |
| 24 | 16.777.216 | 26819 | 10437.9 KB | 694.2 ms | 1.30 s | 1.99 s | 2.58 s | 300 |

Dimensione della prova: 256 B in forma binaria (3 punti di curva), 1203 B come JSON con gli 8 input pubblici.

![Generazione della prova](figures/fig_proof_by_height.png)

## Dettaglio delle misure

| Misura | n | Media | Dev. std | p50 | p95 | Min – Max |
| --- | --- | --- | --- | --- | --- | --- |
| Verifica Groth16 pura (Go) | 1000 | 3.6 ms | 0.3 ms | 3.5 ms | 4.1 ms | 3.3 ms – 5.5 ms |
| Verifica tramite Fabric, query (h = 16) | 100 | 241.1 ms | 25.5 ms | 238.2 ms | 282.5 ms | 182.3 ms – 340.9 ms |
| Verifica tramite Fabric, invoke con commit (h = 16) | 100 | 550.3 ms | 31.5 ms | 546.3 ms | 605.7 ms | 489.2 ms – 642.7 ms |
| Lettura del percorso Merkle dal ledger (h = 16) | 1000 | 246.0 ms | 30.1 ms | 242.0 ms | 297.7 ms | 174.8 ms – 513.7 ms |
| Registrazione singola (fino al commit) | 100 | 808.4 ms | 92.7 ms | 792.4 ms | 991.7 ms | 676.1 ms – 1.20 s |
| Registrazione in batch da 10 (fino al commit) | 10 | 1.86 s | 57.1 ms | 1.87 s | 1.94 s | 1.77 s – 1.94 s |
| Firma dei 2 testimoni di misconduct | 60 | 1.10 s | 164.0 ms | 1.08 s | 1.19 s | 886.5 ms – 1.96 s |
| Reveal, contributi in sequenza | 30 | 3.75 s | 428.4 ms | 3.72 s | 4.30 s | 3.09 s – 5.11 s |
| Reveal, contributi in parallelo | 30 | 2.15 s | 223.4 ms | 2.18 s | 2.46 s | 1.76 s – 2.60 s |
| Decifratura parziale di un validatore (Go) | 1000 | 2.7 ms | 0.3 ms | 2.7 ms | 3.2 ms | 2.2 ms – 4.6 ms |
| Combinazione dei contributi del reveal (Go) | 1000 | 2.9 ms | 0.4 ms | 2.9 ms | 3.6 ms | 2.4 ms – 4.8 ms |
| Poseidon a 2 input (Go) | 1000 | 0.2 ms | 0.1 ms | 0.2 ms | 0.5 ms | 0.2 ms – 1.4 ms |
| Overhead di `docker exec` | 100 | 93.9 ms | 9.2 ms | 92.6 ms | 108.9 ms | 79.9 ms – 130.9 ms |

![Reveal](figures/fig_reveal.png)

## Throughput delle autenticazioni

| RSU concorrenti | Autenticazioni/s | Esito | Latenza media | Latenza p95 |
| --- | --- | --- | --- | --- |
| 1 | 1.86 | 5/5 riuscite | 538.5 ms | 579.1 ms |
| 4 | 7.50 | 20/20 riuscite | 531.8 ms | 589.1 ms |
| 8 | 13.10 | 40/40 riuscite | 609.4 ms | 638.0 ms |
| 16 | 22.65 | 80/80 riuscite | 701.2 ms | 785.8 ms |

Ogni autenticazione è una transazione `VerifyProof` completa (endorsement su 3 peer, ordering, commit).

![Throughput](figures/fig_throughput.png)

## Occupazione del World State

| Operazione | Byte scritti (chiavi + valori) |
| --- | --- |
| Registrazione, 1 albero (h = 16) | 2325 B |
| Registrazione, 3 alberi (h = 8, 16, 24) | 6270 B |
| di cui record del veicolo | 221 B |
| Autenticazione (nullifier, messaggio, cifratura) | 673 B |
| Report di misconduct + reveal completo | 2121 B |

Misurati sul World State (differenza prima/dopo l'operazione); non includono l'overhead dei blocchi e delle transazioni nel ledger.

## Confronto con una baseline basata su Trusted Authority

Baseline minima implementata e misurata nello stesso ambiente (Go, ECDSA P-256): la TA firma un certificato di pseudonimo, il veicolo firma il messaggio con la chiave di pseudonimo, la RSU verifica certificato e firma e controlla la lista di revoca; il reveal è una ricerca nel database della TA.

| Operazione | Baseline TA | DAPA |
| --- | --- | --- |
| Lato veicolo, per messaggio | 20.4 µs (firma ECDSA) | 1.73 s (prova Groth16, h = 16) |
| Verifica crittografica lato RSU | 0.118 ms (2 verifiche ECDSA + CRL) | 3.61 ms (Groth16) |
| Reveal dell'identità | 30 ns (lookup della TA) | 2.15 s (soglia 3 su 4, contributi in parallelo, su Fabric) |
| Chi può de-anonimizzare | la sola TA, in qualunque momento | 3 validatori su 4, solo dopo un report con 2 testimoni |
| Collegabilità dei messaggi | messaggi con lo stesso pseudonimo collegabili | nullifier diverso per ogni messaggio |
| Punto singolo di fiducia | sì (TA) | no (consorzio) |

## Ablazioni (analisi qualitativa)

- **DAPA senza ZKP**: il veicolo firmerebbe con una chiave pubblica fissa; il costo coincide con quello della baseline, ma tutti i messaggi dello stesso veicolo diventano collegabili e l'anonimato si perde.
- **DAPA senza soglia**: un solo validatore deterrebbe la chiave di decifratura; il reveal richiederebbe un solo contributo, ma quel validatore potrebbe de-anonimizzare chiunque da solo, reintroducendo una Trusted Authority.

## Effetto del BatchTimeout dell'orderer

Stesso benchmark eseguito con configurazioni diverse della rete: il `BatchTimeout` è il tempo massimo che l'orderer attende prima di chiudere un blocco (default di Fabric: 2 s). Valori in mediana (p50).

| Misura | BatchTimeout 250ms | BatchTimeout 2s |
| --- | --- | --- |
| Registrazione singola (fino al commit) | 792.4 ms | 2.54 s |
| Verifica con commit (h = 16) | 546.3 ms | 2.29 s |
| Verifica senza commit, query (h = 16) | 238.2 ms | 231.9 ms |
| Reveal, contributi in sequenza | 3.72 s | 12.53 s |
| Reveal, contributi in parallelo | 2.18 s | 7.29 s |
| Throughput massimo (autenticazioni/s) | 22.65 | 5.80 |

Le misure che non passano dal consenso (generazione e verifica crittografica della prova) non dipendono da questo parametro.

## Riproducibilità

```
benchmark.bat                  # entrambe le configurazioni del BatchTimeout + report
benchmark_quick.bat            # prova rapida della pipeline
cd client
python report.py --labels bt250ms bt2s   # rigenera questo report dai dati grezzi
```

