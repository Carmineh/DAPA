# DAPA: Decentralized Anonymous Authentication with Privacy-Preserving Accountability

Prototype developed for a Master's thesis in Computer Science at the University of Salerno
(A.Y. 2026/2027).

DAPA lets vehicles authenticate anonymously to Road Side Units (RSUs) with zk-SNARKs (Groth16),
while still allowing a misbehaving vehicle to be identified. Identity disclosure is not held by a
single Trusted Authority: it requires the cooperation of a threshold of organizations (t = 3 out of
n = 4) running a Hyperledger Fabric consortium. Each proof carries an ElGamal encryption of the
vehicle's identity on BabyJubJub, under a consortium key generated with a distributed key
generation (DKG) protocol.

This is a **feasibility study**: the code demonstrates the architecture and measures its costs, and
it is not meant for production use (see [Security notes](#security-notes)).

## Key results

Measured on a single laptop (Intel Core i5-13420H, 16 GB RAM), orderer BatchTimeout 250 ms, Merkle
tree of height 16. The full report is in [`docs/PERFORMANCE_REPORT.md`](docs/PERFORMANCE_REPORT.md)
and the raw data is in `results/`.

| Operation | Mean |
| --- | --- |
| Proof generation (vehicle) | 1.73 s |
| Groth16 verification (cryptography only) | 3.6 ms |
| Verification through Fabric, without commit | 241 ms |
| Verification through Fabric, with commit (replay protection) | 550 ms |
| Vehicle registration | 808 ms |
| Threshold reveal (parallel contributions) | 2.15 s |
| Throughput with 16 concurrent RSUs (lower bound) | 22.6 auth/s |
| Ledger storage per vehicle | 2325 B |

## Repository structure

| Path | Content |
| --- | --- |
| `chaincode/` | Go smart contract: registration, on-chain Groth16 verification, revocation, threshold reveal |
| `chaincode/access_control.go` | Roles and organizations allowed to call each function |
| `chaincode/accountability.go` | DKG, misconduct reports and threshold reveal |
| `chaincode/babyjub.go` | BabyJubJub curve (threshold key, partial decryptions) |
| `chaincode/merkle_tree.go` | Vehicle Merkle tree maintained on-chain |
| `chaincode/poseidon*.go` | Poseidon hash, identical to the ZoKrates implementation |
| `chaincode/field.go` | BN254 field elements and binding between proof and arguments |
| `chaincode/zk_verifier.go` | Groth16 verifier (BN254 pairing) |
| `chaincode/*_test.go`, `chaincode/testdata/` | Unit tests (`go test ./...`) |
| `circuits/` | ZoKrates circuit for tree heights 8, 16 and 24, with trusted setup keys |
| `circuits/generate_circuits.py` | Generates the `.zok` circuit and recompiles circuit and keys |
| `client/dapa/` | Shared library: config, Fabric, Poseidon, BabyJubJub, threshold crypto, ZKP, vehicle wallet |
| `client/setup.py` | On-chain setup (Merkle trees, verification key, DKG), run by `startup.bat` |
| `client/check.py` | End-to-end check (`check.bat`), writes `logs/check.log` |
| `client/demo.py` | Interactive demo |
| `client/benchmark.py` | Performance measurements, raw data in `results/<timestamp>_<label>/` |
| `client/report.py` | Builds `docs/PERFORMANCE_REPORT.md` and `docs/figures/` from the raw data |
| `client/set_batch_timeout.py` | Sets the orderer BatchTimeout in `network/configtx.yaml` |
| `config/` | Parameters (tree height, threshold t of n) |
| `network/` | Fabric configuration (`configtx.yaml`, `crypto-config.yaml`) and generated artifacts |
| `scripts/` | Windows scripts to manage the network |
| `docs/` | Performance report and figures |
| `results/` | Raw data of the full benchmark runs |

Top-level scripts:

| Script | Purpose |
| --- | --- |
| `startup.bat` | Full network reset, chaincode deployment and on-chain setup |
| `check.bat` | End-to-end check on the running network |
| `generate_circuits.bat` | Regenerates circuits and keys |
| `benchmark.bat` | Full benchmark (BatchTimeout 2 s and 250 ms) and report |
| `benchmark_quick.bat` | Quick benchmark to check the pipeline |

## Organizations and roles

| Organization | MSP | Roles in the chaincode |
| --- | --- | --- |
| RSU Consortium | `RsuMSP` | Proof verification (`VerifyProof`), misconduct witness, validator |
| Manufacturer A | `ManufAMSP` | Vehicle registration, validator |
| Manufacturer B | `ManufBMSP` | Vehicle registration, validator |
| Transport Authority | `TransportMSP` | Revocation, Law Enforcement (`RequestReveal`), Merkle trees and verification key (admin only), validator |

The caller's identity is always taken from the certificate that signs the transaction, never from
the transaction arguments. Each validator holds a single share of the threshold key.

## On-chain Merkle tree

- A vehicle's leaf is `Poseidon(sk, 0)`, sent as `pkCommitment` at registration.
- The chaincode inserts the leaf at each registration and recomputes the root. Every peer repeats
  the same computation, so no organization can publish an arbitrary root.
- Empty subtrees and revoked leaves are 0.
- The vehicle reads its path with `GetMerkleProof(height, leafIndex)` and generates the proof.
- Roots stay valid for 24 hours; a revocation invalidates all previous roots.
- Trees of height 8, 16 and 24 are kept (capacity 256, 65,536 and 16.7 million vehicles), and each
  registration inserts the leaf in all of them. With the height-8 tree the network accepts at most
  256 vehicles; after that it must be reset with `startup.bat`.

## Threshold accountability

1. **DKG** (`setup.py`): the 4 validators generate the threshold public key `PK` with Feldman's
   scheme. The private key never exists in one place; each validator knows one share.
2. **Authentication**: the circuit also outputs `C1 = r*G` and `C2 = leaf + Poseidon(r*PK)` and
   proves that they encrypt the vehicle's own leaf. The chaincode stores them with the nullifier.
3. **Misconduct**: two distinct RSUs sign the report (`WitnessMisconduct`), then Law Enforcement
   (Transport) opens the request (`RequestReveal`).
4. **Reveal**: 3 of the 4 validators publish `D_j = s_j*C1` (`SubmitPartialDecryption`). The
   chaincode combines the contributions, recovers the leaf and returns the vehicle and the
   manufacturer that registered it (`FinalizeReveal`).

## Getting started

Prerequisites: Docker Desktop, Python 3.9+, the `hyperledger/fabric-*:2.4` and `zokrates/zokrates`
images, and Go for the chaincode tests.

```bat
:: generate certificates, start the network, create the channel, install the chaincode,
:: initialize Merkle trees and verification key (client/setup.py)
startup.bat

:: end-to-end check, writes logs/check.log
check.bat

:: interactive demo
cd client
python demo.py
```

Benchmarks: `benchmark.bat` restarts the network with BatchTimeout 2 s and 250 ms, measures both
configurations and generates the report (2 to 3 hours); `benchmark_quick.bat` is a quick run. To
rebuild the report from the collected data:

```bat
cd client
python report.py --labels bt250ms bt2s
```

Chaincode tests (no running network needed):

```bat
cd chaincode
go test ./...
```

To regenerate circuits and keys, run `generate_circuits.bat` (or
`python circuits/generate_circuits.py`), then `startup.bat`. A new verification key can only be
loaded on a clean ledger, because the key is write-once.

## Security notes

The prototype includes deliberate simplifications, discussed in the thesis:

- The circuit's trusted setup is run by a single party, and the keys in `circuits/` are only meant
  to reproduce the measurements.
- Fabric certificates and keys are generated locally by `startup.bat` and are not part of the
  repository. The CouchDB credentials in `docker-compose.yaml` are Fabric's development defaults.
- The distribution of DKG shares is simulated locally (`client/.validators/`, excluded from git),
  and partial decryptions carry no correctness proof (DLEQ): a wrong contribution makes the
  request fail.
- The revealed identity is visible to the whole consortium; a natural extension is a Fabric
  private data collection.
- The two RSU witnesses are two identities of the same organization, the network uses a single
  Raft orderer, and the Law Enforcement role is played by the Transport Authority.

## License

Released under the MIT License, see [`LICENSE`](LICENSE).
