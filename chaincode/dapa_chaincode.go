package main

import (
	"encoding/json"
	"fmt"
	"log"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

// SmartContract defines the main object extending the Fabric contract
type SmartContract struct {
	contractapi.Contract
}

// Prefissi delle chiavi nel World State: separano gli spazi dei nomi, cosi'
// un valore scelto dal client (es. un nullifier) non puo' collidere con la
// chiave di un altro tipo di record (es. un veicolo).
const (
	prefixVehicle   = "vehicle_"
	prefixRoot      = "root_"
	prefixNullifier = "nullifier_"
	prefixReveal    = "reveal_"
	prefixVKey      = "vkey_"
	prefixCommit    = "commit_"
)

// Finestre temporali di validita' (secondi)
const (
	maxClockSkew     = 60    // tolleranza per timestamp nel futuro
	maxMerkleRootAge = 86400 // una radice Merkle resta valida per 24 ore
	maxMessageLength = 1024  // lunghezza massima del messaggio V2X (byte)
)

// maxProofAge: la prova deve essere generata da meno di 10 minuti.
// E' una variabile solo per permettere ai test di usare prove di fixture.
var maxProofAge int64 = 600

// Veicolo represents the data structure saved on the Ledger
type Veicolo struct {
	ObjectType   string `json:"docType"`
	IDVeicolo    string `json:"idVeicolo"`
	PkCommitment string `json:"pkCommitment"` // foglia Poseidon(sk, 0)
	LeafIndex    int64  `json:"leafIndex"`    // posizione della foglia negli alberi Merkle
	RegisteredBy string `json:"registeredBy"` // costruttore che conosce l'identita' reale (VIN)
	Revoked      bool   `json:"revoked"`
}

// NullifierRegistro defines the structure to track spent nullifiers
type NullifierRegistro struct {
	ObjectType string `json:"docType"`
	IDEvento   string `json:"idEvento"`
	Message    string `json:"message"` // messaggio V2X autenticato dalla prova
	MerkleRoot string `json:"merkleRoot"`
	Timestamp  int64  `json:"timestamp"`
	VerifiedBy string `json:"verifiedBy"`
	// Cifratura della foglia del veicolo sotto la chiave del consorzio:
	// e' cio' che permette il reveal a soglia in caso di misconduct.
	C1 PointJSON `json:"c1"`
	C2 string    `json:"c2"`
}

// VehicleRegistration represents a single vehicle registration record in a batch
type VehicleRegistration struct {
	IDVeicolo    string `json:"idVeicolo"`
	PkCommitment string `json:"pkCommitment"`
}

// ============================================================================
// Helper
// ============================================================================

func putJSON(ctx contractapi.TransactionContextInterface, key string, v interface{}) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JSON for %s: %v", key, err)
	}
	if err := ctx.GetStub().PutState(key, b); err != nil {
		return nil, fmt.Errorf("failed to write %s to ledger: %v", key, err)
	}
	return b, nil
}

func txTime(ctx contractapi.TransactionContextInterface) (int64, error) {
	ts, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return 0, fmt.Errorf("failed to retrieve transaction timestamp: %v", err)
	}
	return ts.Seconds, nil
}

// registration raccoglie le registrazioni di una transazione (singola o batch).
type registration struct {
	ctx       contractapi.TransactionContextInterface
	registrar string
	trees     *treeSession
	seenIDs   map[string]bool
	seenLeafs map[string]bool
	count     int64
}

func newRegistration(ctx contractapi.TransactionContextInterface, registrar string) (*registration, error) {
	trees, err := newTreeSession(ctx)
	if err != nil {
		return nil, err
	}
	var count int64
	b, err := ctx.GetStub().GetState(keyVehicleCnt)
	if err != nil {
		return nil, err
	}
	if b != nil {
		if _, err := fmt.Sscan(string(b), &count); err != nil {
			return nil, err
		}
	}
	return &registration{ctx: ctx, registrar: registrar, trees: trees,
		seenIDs: map[string]bool{}, seenLeafs: map[string]bool{}, count: count}, nil
}

// add valida un veicolo, inserisce la sua foglia negli alberi e lo salva.
// Restituisce (nil, nil) se il veicolo e' gia' registrato.
func (r *registration) add(reg VehicleRegistration) ([]byte, error) {
	if reg.IDVeicolo == "" {
		return nil, fmt.Errorf("vehicle ID cannot be empty")
	}
	leaf, err := canonicalField(reg.PkCommitment)
	if err != nil {
		return nil, fmt.Errorf("pkCommitment di %s non valido: %v", reg.IDVeicolo, err)
	}
	if leaf == "0" {
		return nil, fmt.Errorf("pkCommitment di %s non valido: 0 e' riservato alle foglie vuote", reg.IDVeicolo)
	}

	key := prefixVehicle + reg.IDVeicolo
	existing, err := r.ctx.GetStub().GetState(key)
	if err != nil {
		return nil, fmt.Errorf("failed to read from ledger: %v", err)
	}
	if existing != nil || r.seenIDs[reg.IDVeicolo] {
		return nil, nil
	}

	commitKey := prefixCommit + leaf
	existingCommit, err := r.ctx.GetStub().GetState(commitKey)
	if err != nil {
		return nil, fmt.Errorf("failed to read from ledger: %v", err)
	}
	if existingCommit != nil || r.seenLeafs[leaf] {
		return nil, fmt.Errorf("il commitment del veicolo %s e' gia' registrato", reg.IDVeicolo)
	}

	index, err := r.trees.insert(mustBig(leaf))
	if err != nil {
		return nil, err
	}
	r.seenIDs[reg.IDVeicolo] = true
	r.seenLeafs[leaf] = true
	r.count++

	if err := r.ctx.GetStub().PutState(commitKey, []byte(reg.IDVeicolo)); err != nil {
		return nil, err
	}
	return putJSON(r.ctx, key, Veicolo{
		ObjectType:   "veicolo",
		IDVeicolo:    reg.IDVeicolo,
		PkCommitment: leaf,
		LeafIndex:    index,
		RegisteredBy: r.registrar,
		Revoked:      false,
	})
}

func (r *registration) commit() error {
	if err := r.ctx.GetStub().PutState(keyVehicleCnt, []byte(fmt.Sprint(r.count))); err != nil {
		return err
	}
	return r.trees.flush()
}

// ============================================================================
// Registrazione
// ============================================================================

// RegisterVehicle registra un veicolo: salva commitment e quote Shamir e inserisce
// la foglia negli alberi Merkle on-chain. Autorizzati: costruttori (ManufA, ManufB).
func (s *SmartContract) RegisterVehicle(
	ctx contractapi.TransactionContextInterface,
	idVeicolo string,
	pkCommitment string,
) error {
	registrar, err := requireRole(ctx, RoleRegistrar, "RegisterVehicle")
	if err != nil {
		return err
	}
	reg, err := newRegistration(ctx, registrar)
	if err != nil {
		return err
	}
	vehicleJSON, err := reg.add(VehicleRegistration{idVeicolo, pkCommitment})
	if err != nil {
		return err
	}
	if vehicleJSON == nil {
		return fmt.Errorf("vehicle ID %s already registered", idVeicolo)
	}
	if err := reg.commit(); err != nil {
		return err
	}
	return ctx.GetStub().SetEvent("RegistrationEvent", vehicleJSON)
}

// RegisterVehiclesBatch registra piu' veicoli in una sola transazione (gli alberi
// vengono aggiornati una volta sola). I veicoli gia' registrati vengono saltati.
// Autorizzati: costruttori.
func (s *SmartContract) RegisterVehiclesBatch(
	ctx contractapi.TransactionContextInterface,
	batchJSON string,
) (int, error) {
	registrar, err := requireRole(ctx, RoleRegistrar, "RegisterVehiclesBatch")
	if err != nil {
		return 0, err
	}

	var batch []VehicleRegistration
	if err := json.Unmarshal([]byte(batchJSON), &batch); err != nil {
		return 0, fmt.Errorf("failed to unmarshal batch JSON: %v", err)
	}

	reg, err := newRegistration(ctx, registrar)
	if err != nil {
		return 0, err
	}
	registered := 0
	for _, v := range batch {
		b, err := reg.add(v)
		if err != nil {
			return 0, err
		}
		if b != nil {
			registered++
		}
	}
	if err := reg.commit(); err != nil {
		return 0, err
	}

	evt, _ := json.Marshal(map[string]interface{}{"registered": registered, "registeredBy": registrar})
	if err := ctx.GetStub().SetEvent("BatchRegistrationEvent", evt); err != nil {
		return 0, err
	}
	return registered, nil
}

// ReadVehicle restituisce il veicolo dal World State dato il suo ID
func (s *SmartContract) ReadVehicle(ctx contractapi.TransactionContextInterface, idVeicolo string) (*Veicolo, error) {
	vehicleBytes, err := ctx.GetStub().GetState(prefixVehicle + idVeicolo)
	if err != nil {
		return nil, fmt.Errorf("failed to read from ledger: %v", err)
	}
	if vehicleBytes == nil {
		return nil, fmt.Errorf("the vehicle %s does not exist", idVeicolo)
	}

	var veicolo Veicolo
	if err := json.Unmarshal(vehicleBytes, &veicolo); err != nil {
		return nil, err
	}
	return &veicolo, nil
}

// RevokeVehicle revoca un veicolo: la sua foglia viene azzerata in tutti gli
// alberi e tutte le radici precedenti diventano invalide, quindi il veicolo non
// puo' piu' autenticarsi nemmeno con prove generate prima della revoca.
// I veicoli onesti devono rigenerare la prova con il nuovo percorso.
// Autorizzati: autorita' dei trasporti.
func (s *SmartContract) RevokeVehicle(
	ctx contractapi.TransactionContextInterface,
	idVeicolo string,
) error {
	if _, err := requireRole(ctx, RoleRevoker, "RevokeVehicle"); err != nil {
		return err
	}

	veicolo, err := s.ReadVehicle(ctx, idVeicolo)
	if err != nil {
		return err
	}
	if veicolo.Revoked {
		return fmt.Errorf("vehicle %s is already revoked", idVeicolo)
	}

	trees, err := newTreeSession(ctx)
	if err != nil {
		return err
	}
	if err := trees.revoke(veicolo.LeafIndex); err != nil {
		return err
	}
	if err := trees.flush(); err != nil {
		return err
	}

	veicolo.Revoked = true
	updated, err := putJSON(ctx, prefixVehicle+idVeicolo, veicolo)
	if err != nil {
		return err
	}
	return ctx.GetStub().SetEvent("RevocationEvent", updated)
}

// ============================================================================
// Chiavi di verifica
// ============================================================================
// SetVerificationKey registra la verification key ZoKrates per una data altezza
// dell'albero. La chiave e' write-once: una volta caricata non puo' essere
// sostituita (altrimenti chi la sostituisce potrebbe falsificare qualunque prova).
// Ricaricare la stessa identica chiave e' consentito (operazione idempotente).
// Autorizzati: admin di RoleSetupAdmin.
func (s *SmartContract) SetVerificationKey(
	ctx contractapi.TransactionContextInterface,
	height int,
	vkJSON string,
) error {
	if _, err := requireRole(ctx, RoleSetupAdmin, "SetVerificationKey"); err != nil {
		return err
	}
	if err := requireAdmin(ctx, "SetVerificationKey"); err != nil {
		return err
	}
	if height <= 0 || height > 64 {
		return fmt.Errorf("altezza dell'albero non valida: %d", height)
	}

	var vk VerificationKeyJSON
	if err := json.Unmarshal([]byte(vkJSON), &vk); err != nil {
		return fmt.Errorf("verification key non valida: %v", err)
	}
	if len(vk.IC) != NumPublicInputs+1 {
		return fmt.Errorf("verification key incompatibile: %d punti IC, attesi %d", len(vk.IC), NumPublicInputs+1)
	}
	normalized, err := json.Marshal(vk)
	if err != nil {
		return err
	}

	vkKey := fmt.Sprintf("%s%d", prefixVKey, height)
	existing, err := ctx.GetStub().GetState(vkKey)
	if err != nil {
		return fmt.Errorf("failed to read from ledger: %v", err)
	}
	if existing != nil {
		if sameVerificationKey(existing, normalized) {
			return nil
		}
		return fmt.Errorf("ACCESSO NEGATO: la verification key per l'altezza %d e' gia' registrata e non puo' essere sostituita", height)
	}
	return ctx.GetStub().PutState(vkKey, normalized)
}

// ============================================================================
// Autenticazione anonima
// ============================================================================

// VerifyProof riceve la prova crittografica e i parametri pubblici per la validazione.
// Autorizzati: RSU.
//
// Controlli, in ordine:
//  0. Il chiamante e' una RSU.
//  1. Legame prova-argomenti: id_evento = Poseidon(H(messaggio), timestamp),
//     nullifier e merkleRoot devono coincidere con gli input pubblici della
//     prova (la prova vale solo per quel messaggio), e la foglia deve essere
//     cifrata sotto la chiave di soglia del consorzio.
//  2. Freschezza del timestamp rispetto al tempo della transazione.
//  3. La radice Merkle e' stata calcolata dal chaincode, non precede una revoca e non e' scaduta.
//  4. Verifica matematica Groth16 con la chiave registrata per quell'altezza.
//  5. Il nullifier non e' gia' stato usato (anti-replay).
func (s *SmartContract) VerifyProof(
	ctx contractapi.TransactionContextInterface,
	proofParams string,
	message string,
	nullifier string,
	merkleRoot string,
	timestamp int64,
	height int,
) (bool, error) {
	// 0. Controllo d'accesso
	verifier, err := requireRole(ctx, RoleVerifier, "VerifyProof")
	if err != nil {
		return false, err
	}

	// 1. Legame tra la prova, il messaggio e gli argomenti dichiarati:
	//    id_evento = Poseidon(H(messaggio), timestamp) e' un input pubblico
	//    della prova, quindi la prova vale solo per questo messaggio e
	//    questo timestamp.
	if message == "" || len(message) > maxMessageLength {
		return false, fmt.Errorf("messaggio vuoto o piu' lungo di %d byte", maxMessageLength)
	}
	if timestamp <= 0 {
		return false, fmt.Errorf("timestamp non valido")
	}
	idEvento := EventID(message, timestamp).String()
	var proof ProofJSON
	if err := json.Unmarshal([]byte(proofParams), &proof); err != nil {
		return false, fmt.Errorf("prova non valida: %v", err)
	}
	pub, err := bindPublicInputs(&proof, idEvento, nullifier, merkleRoot)
	if err != nil {
		return false, err
	}
	// La foglia deve essere cifrata sotto la chiave di soglia del consorzio,
	// altrimenti il veicolo non sarebbe piu' rintracciabile.
	consortiumPK, err := readConsortiumKey(ctx)
	if err != nil {
		return false, err
	}
	if !pub.PK.Equal(consortiumPK) {
		return false, fmt.Errorf("ACCESSO NEGATO: la prova non usa la chiave pubblica di soglia del consorzio")
	}

	// 2. Barriera temporale
	blockchainTime, err := txTime(ctx)
	if err != nil {
		return false, err
	}
	timeDifference := blockchainTime - timestamp
	if timeDifference > maxProofAge {
		return false, fmt.Errorf("ACCESSO NEGATO: la prova ZKP è scaduta (generata più di 10 minuti fa, delta: %d secondi)", timeDifference)
	}
	if timeDifference < -maxClockSkew {
		return false, fmt.Errorf("ACCESSO NEGATO: timestamp non valido (la prova è nel futuro rispetto alla blockchain, delta: %d secondi)", timeDifference)
	}

	// 3. Barriera di validita' della radice Merkle
	//    (calcolata dal chaincode, non revocata e non scaduta)
	rootBytes, err := ctx.GetStub().GetState(rootKey(height, pub.MerkleRoot))
	if err != nil {
		return false, fmt.Errorf("failed to query Merkle Root from ledger: %v", err)
	}
	if rootBytes == nil {
		return false, fmt.Errorf("ACCESSO NEGATO: la radice Merkle %s non è registrata o non è valida", merkleRoot)
	}
	var rootRecord MerkleRootRecord
	if err := json.Unmarshal(rootBytes, &rootRecord); err != nil {
		return false, fmt.Errorf("failed to unmarshal Merkle Root record: %v", err)
	}
	treeMeta, err := readTreeMeta(ctx, height)
	if err != nil {
		return false, err
	}
	if rootRecord.RevocationSeq != treeMeta.RevocationSeq {
		return false, fmt.Errorf("ACCESSO NEGATO: la radice Merkle %s precede una revoca e non è più valida", merkleRoot)
	}
	if blockchainTime-rootRecord.Timestamp > maxMerkleRootAge {
		return false, fmt.Errorf("ACCESSO NEGATO: la radice Merkle %s è scaduta (più vecchia di 24 ore, delta: %d secondi)", merkleRoot, blockchainTime-rootRecord.Timestamp)
	}

	// 4. Barriera matematica: nessuna chiave di riserva, la VK deve essere registrata
	vkBytes, err := ctx.GetStub().GetState(fmt.Sprintf("%s%d", prefixVKey, height))
	if err != nil {
		return false, fmt.Errorf("failed to read verification key: %v", err)
	}
	if vkBytes == nil {
		return false, fmt.Errorf("ACCESSO NEGATO: nessuna verification key registrata per l'altezza %d", height)
	}
	valid, err := VerifyGroth16(proofParams, string(vkBytes))
	if err != nil {
		return false, fmt.Errorf("errore matematico durante l'elaborazione ZKP: %v", err)
	}
	if !valid {
		return false, fmt.Errorf("ACCESSO NEGATO: la prova Zero-Knowledge non è valida")
	}

	// 5. Anti-replay tramite nullifier
	nullifierKey := prefixNullifier + pub.Nullifier
	existingNullifier, err := ctx.GetStub().GetState(nullifierKey)
	if err != nil {
		return false, fmt.Errorf("failed to read nullifier from ledger: %v", err)
	}
	if existingNullifier != nil {
		return false, fmt.Errorf("replay attack detected: nullifier %s already exists", nullifier)
	}

	nullifierJSON, err := putJSON(ctx, nullifierKey, NullifierRegistro{
		ObjectType: "nullifier",
		IDEvento:   pub.IDEvento,
		Message:    message,
		MerkleRoot: pub.MerkleRoot,
		Timestamp:  timestamp,
		VerifiedBy: verifier,
		C1:         pub.C1.JSON(),
		C2:         pub.C2,
	})
	if err != nil {
		return false, err
	}
	if err := ctx.GetStub().SetEvent("AuthenticationPassed", nullifierJSON); err != nil {
		return false, fmt.Errorf("failed to emit AuthenticationPassed event: %v", err)
	}
	return true, nil
}

// main function serves as the entry point for the smart contract execution
func main() {
	chaincode, err := contractapi.NewChaincode(new(SmartContract))
	if err != nil {
		log.Panicf("Error creating DAPA smart contract: %v", err)
	}

	if err := chaincode.Start(); err != nil {
		log.Panicf("Error starting DAPA smart contract: %v", err)
	}
}

// sameVerificationKey confronta due verification key per contenuto e non per
// testo: con CouchDB come state database Fabric restituisce i documenti JSON
// con le chiavi riordinate, quindi un confronto byte per byte fallirebbe.
func sameVerificationKey(a, b []byte) bool {
	var va, vb VerificationKeyJSON
	if json.Unmarshal(a, &va) != nil || json.Unmarshal(b, &vb) != nil {
		return false
	}
	ja, errA := json.Marshal(va)
	jb, errB := json.Marshal(vb)
	return errA == nil && errB == nil && string(ja) == string(jb)
}
