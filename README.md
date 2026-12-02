# DAPA — Decentralized Anonymous Authentication with Privacy-Preserving Accountability

Prototipo di tesi magistrale: autenticazione anonima di veicoli verso le RSU tramite zk-SNARK (Groth16),
con de-anonimizzazione a soglia (ElGamal su BabyJubJub, chiave generata con DKG, t = 3 su n = 4)
gestita da un consorzio Hyperledger Fabric al posto di una Trusted Authority.

Il progetto accompagna la tesi di Laurea Magistrale in Informatica *DAPA: autenticazione anonima
decentralizzata con accountability a soglia per veicoli connessi* (Università degli Studi di Salerno,
A.A. 2026/2027). È uno **studio di fattibilità**: il codice serve a dimostrare l'architettura e a
misurarne i costi, non è pensato per l'uso in produzione (vedi [Note di sicurezza](#note-di-sicurezza)).

## Risultati principali

Misure su un singolo PC (Intel Core i5-13420H, 16 GB RAM), BatchTimeout 250 ms, albero di altezza 16.
Report completo in [`docs/PERFORMANCE_REPORT.md`](docs/PERFORMANCE_REPORT.md), dati grezzi in `results/`.

| Operazione | Media |
|---|---|
| Generazione della prova (veicolo) | 1,73 s |
| Verifica Groth16 (sola crittografia) | 3,6 ms |
| Verifica tramite Fabric, senza / con commit | 241 ms / 550 ms |
| Registrazione di un veicolo | 808 ms |
| Reveal a soglia (contributi in parallelo) | 2,15 s |
| Throughput con 16 RSU concorrenti (limite inferiore) | 22,6 aut./s |
| Occupazione del registro per veicolo | 2325 B |

## Struttura

```
chaincode/        Smart contract Go (registrazione, verifica Groth16 on-chain, revoca, reveal a soglia)
  access_control.go   ruoli e organizzazioni autorizzate per ogni funzione
  accountability.go   DKG, report di misconduct e reveal a soglia
  babyjub.go          curva BabyJubJub (chiave di soglia, decifrature parziali)
  merkle_tree.go      albero Merkle dei veicoli mantenuto on-chain
  poseidon*.go        hash Poseidon identico a quello di ZoKrates
  field.go            elementi di campo BN254 e legame prova/argomenti
  zk_verifier.go      verificatore Groth16 (pairing BN254)
  *_test.go, testdata/  test (go test ./...)
circuits/         Circuito ZoKrates per le altezze 8, 16, 24 + chiavi del trusted setup
  generate_circuits.py  genera il circuito (.zok) e rigenera chiavi e circuito compilato
client/
  dapa/           libreria condivisa: config, Fabric, Poseidon, BabyJubJub, soglia, ZKP, portafoglio veicoli
  setup.py        setup on-chain (alberi Merkle, verification key, DKG), lanciato da startup.bat
  check.py        controllo end-to-end (check.bat), scrive logs/check.log
  demo.py         demo interattiva
  benchmark.py    misure di prestazione -> results/<data_ora>_<etichetta>/ (dati grezzi)
  report.py       genera docs/PERFORMANCE_REPORT.md e docs/figures/ dai dati grezzi
  set_batch_timeout.py  imposta il BatchTimeout dell'orderer in network/configtx.yaml
config/           parametri (altezza dell'albero, soglia t su n)
network/          configurazione Fabric (configtx.yaml, crypto-config.yaml) e artefatti generati
scripts/          script Windows di gestione della rete
docs/             report delle prestazioni e figure
results/          dati grezzi dei benchmark completi (samples.csv, go_measures.json, meta.json)
docker-compose.yaml
startup.bat           reset completo della rete + deploy del chaincode + setup on-chain
check.bat             controllo end-to-end sulla rete avviata
generate_circuits.bat rigenera circuiti e chiavi
benchmark.bat         benchmark completo (BatchTimeout 2s e 250ms) + report
benchmark_quick.bat   benchmark rapido per verificare la pipeline
```

## Organizzazioni e ruoli

| Organizzazione | MSP | Ruoli nel chaincode |
|---|---|---|
| RSU Consortium | `RsuMSP` | verifica delle prove (`VerifyProof`), testimone di misconduct, validatore |
| Manufacturer A | `ManufAMSP` | registrazione veicoli, validatore |
| Manufacturer B | `ManufBMSP` | registrazione veicoli, validatore |
| Transport Authority | `TransportMSP` | revoca, Law Enforcement (`RequestReveal`), alberi Merkle e verification key (solo admin), validatore |

L'identità del chiamante è sempre ricavata dal certificato che firma la transazione, mai dagli argomenti.
Ogni validatore custodisce una sola quota della chiave di soglia: `t = 3` su `n = 4`.

## Albero Merkle on-chain

- Foglia di un veicolo: `Poseidon(sk, 0)`, inviata come `pkCommitment` in registrazione.
- Il chaincode inserisce la foglia a ogni registrazione e ricalcola la radice: ogni peer ripete lo
  stesso calcolo, quindi nessuna organizzazione può pubblicare una radice arbitraria.
- Sottoalberi vuoti e foglie revocate valgono 0.
- Il veicolo legge il proprio percorso con `GetMerkleProof(altezza, leafIndex)` e genera la prova.
- Le radici restano valide 24 ore; una revoca invalida tutte le radici precedenti.
- Sono mantenuti alberi di altezza 8, 16 e 24 (capacità 256, 65.536 e 16,7 milioni di veicoli):
  ogni registrazione inserisce la foglia in tutti. Con l'albero da 8 la rete accetta al massimo
  256 veicoli: superato il limite, va resettata con `startup.bat`.

## Accountability a soglia

- **DKG** (`setup.py`): i 4 validatori generano con Feldman la chiave pubblica di soglia `PK`;
  la chiave privata non esiste intera da nessuna parte, ognuno ne conosce una quota.
- **Autenticazione**: il circuito produce anche `C1 = r*G`, `C2 = foglia + Poseidon(r*PK)` e
  dimostra che cifrano proprio la foglia del veicolo; il chaincode le salva con il nullifier.
- **Misconduct**: due RSU distinte firmano il report (`WitnessMisconduct`), la Law Enforcement
  (Transport) apre la richiesta (`RequestReveal`).
- **Reveal**: 3 validatori su 4 pubblicano `D_j = s_j*C1` (`SubmitPartialDecryption`); il chaincode
  combina i contributi, ricava la foglia e indica il veicolo e il costruttore che lo ha registrato.
- Semplificazioni dello studio di fattibilità: nessuna prova di correttezza (DLEQ) delle
  decifrature parziali (un contributo errato fa fallire la richiesta), identità rivelata visibile
  al consorzio (estensione: private data collection), distribuzione privata delle quote del DKG
  simulata localmente (`client/.validators/`).

## Avvio

Prerequisiti: Docker Desktop, Python 3.9+, immagini `hyperledger/fabric-*:2.4` e `zokrates/zokrates`.

```bat
startup.bat                 :: genera certificati, avvia la rete, crea il canale, installa il chaincode,
                            :: inizializza alberi Merkle e verification key (client/setup.py)
check.bat                   :: controllo end-to-end, scrive logs/check.log
cd client
python demo.py              :: demo interattiva
```

Benchmark: `benchmark.bat` riavvia la rete con BatchTimeout 2s e 250ms, misura entrambe le configurazioni
e genera il report (2-3 ore); `benchmark_quick.bat` è una prova rapida. Per rigenerare il report dai dati
già raccolti: `cd client` e `python report.py --labels bt250ms bt2s`.

Test del chaincode (non richiedono la rete):

```bat
cd chaincode
go test ./...
```

Per rigenerare circuiti e chiavi: `generate_circuits.bat` (o `python circuits/generate_circuits.py`),
poi `startup.bat`.
Una nuova verification key va caricata solo su un ledger pulito (la chiave è write-once).

## Note di sicurezza

Il prototipo contiene semplificazioni volute, discusse nella tesi:

- il trusted setup del circuito è eseguito da un solo soggetto e le chiavi in `circuits/` servono
  solo a riprodurre le misure;
- certificati e chiavi della rete Fabric sono generati localmente da `startup.bat` e non sono
  inclusi nella repository; le credenziali di CouchDB in `docker-compose.yaml` sono quelle di
  sviluppo di Fabric;
- la distribuzione delle quote del DKG è simulata (`client/.validators/`, escluso da git) e le
  decifrature parziali non sono accompagnate da prove di correttezza;
- la rete usa un solo orderer Raft e il ruolo di Law Enforcement è assegnato all'autorità dei trasporti.

## Licenza

Distribuito con licenza MIT: vedi [`LICENSE`](LICENSE).
