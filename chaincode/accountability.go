package main

import (
	"encoding/json"
	"fmt"
	"math/big"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

// ============================================================================
// Accountability a soglia (punto 3)
// ----------------------------------------------------------------------------
// 1. DKG: ogni validatore pubblica gli impegni di Feldman del proprio polinomio;
//    quando tutti hanno contribuito il chaincode calcola la chiave pubblica di
//    soglia PK = somma dei termini noti. La chiave privata non esiste intera
//    da nessuna parte: ogni validatore ne conosce solo una quota.
// 2. A ogni autenticazione la prova contiene (C1, C2), cifratura ElGamal della
//    foglia del veicolo sotto PK, e il circuito garantisce che sia corretta.
// 3. Misconduct: almeno MinWitnesses identita' RSU distinte firmano il report
//    relativo a un nullifier; la Law Enforcement apre la richiesta di reveal.
// 4. Ogni validatore pubblica D_j = s_j * C1 (anche in parallelo). Con almeno
//    RevealThreshold contributi, FinalizeReveal calcola K = sum lambda_j * D_j,
//    ricava la foglia C2 - Poseidon(K) e la associa al veicolo registrato.
//
// Semplificazioni dello studio di fattibilita' (da discutere nella tesi):
//   - le decifrature parziali non sono accompagnate da una prova di correttezza
//     (DLEQ); un contributo errato porta a una foglia inesistente e la richiesta
//     viene marcata FAILED;
//   - l'identita' rivelata e' scritta sul ledger, visibile al consorzio
//     (estensione: private data collection riservata alla Law Enforcement);
//   - la distribuzione privata delle quote del DKG e' simulata dai client.
// ============================================================================

const (
	keyConsortiumPK = "consortium_pk"
	prefixDKG       = "dkg_"
	prefixReport    = "report_"
	MinWitnesses    = 2
)

// RoleWitness: chi puo' firmare un report di misconduct (le RSU).
var RoleWitness = []string{MspRSU}

// DKGContribution e' il contributo pubblico di un validatore al DKG.
type DKGContribution struct {
	ObjectType  string      `json:"docType"`
	Validator   string      `json:"validator"`
	ShareIndex  int         `json:"shareIndex"`
	Commitments []PointJSON `json:"commitments"` // A_k = a_k * G, k = 0..t-1
}

// ConsortiumKey e' la chiave pubblica di soglia del consorzio.
type ConsortiumKey struct {
	ObjectType string    `json:"docType"`
	PK         PointJSON `json:"pk"`
	Threshold  int       `json:"threshold"`
	Validators int       `json:"validators"`
}

// MisconductReport raccoglie le firme dei testimoni su un'autenticazione sospetta.
type MisconductReport struct {
	ObjectType string   `json:"docType"`
	ReportID   string   `json:"reportID"`
	Nullifier  string   `json:"nullifier"`
	Evidence   string   `json:"evidence"`
	Witnesses  []string `json:"witnesses"` // identita' (certificati) distinte
	CreatedAt  int64    `json:"createdAt"`
}

// RevealRequest traccia una richiesta di de-anonimizzazione.
type RevealRequest struct {
	ObjectType      string               `json:"docType"`
	RequestID       string               `json:"requestID"`
	ReportID        string               `json:"reportID"`
	Nullifier       string               `json:"nullifier"`
	C1              PointJSON            `json:"c1"`
	C2              string               `json:"c2"`
	RequestedBy     string               `json:"requestedBy"`
	CreatedAt       int64                `json:"createdAt"`
	Partials        map[string]PointJSON `json:"partials"` // MSP del validatore -> D_j
	Status          string               `json:"status"`   // PENDING, REVEALED, FAILED
	RevealedVehicle string               `json:"revealedVehicle,omitempty" metadata:",optional"`
	RegisteredBy    string               `json:"registeredBy,omitempty" metadata:",optional"`
}

func readJSON(ctx contractapi.TransactionContextInterface, key string, v interface{}) (bool, error) {
	b, err := ctx.GetStub().GetState(key)
	if err != nil {
		return false, fmt.Errorf("failed to read %s: %v", key, err)
	}
	if b == nil {
		return false, nil
	}
	return true, json.Unmarshal(b, v)
}

// ============================================================================
// DKG
// ============================================================================

// SubmitDKGCommitments registra gli impegni di Feldman del validatore chiamante
// (RevealThreshold punti). Quando tutti i validatori hanno contribuito viene
// calcolata la chiave pubblica di soglia. Autorizzati: validatori, una volta.
func (s *SmartContract) SubmitDKGCommitments(ctx contractapi.TransactionContextInterface, commitmentsJSON string) error {
	validator, err := requireRole(ctx, RoleValidator, "SubmitDKGCommitments")
	if err != nil {
		return err
	}
	if exists, err := readJSON(ctx, keyConsortiumPK, &ConsortiumKey{}); err != nil || exists {
		if err != nil {
			return err
		}
		return fmt.Errorf("il DKG e' gia' concluso: la chiave del consorzio esiste")
	}
	if exists, err := readJSON(ctx, prefixDKG+validator, &DKGContribution{}); err != nil || exists {
		if err != nil {
			return err
		}
		return fmt.Errorf("il validatore %s ha gia' inviato il proprio contributo al DKG", validator)
	}

	var commitments []PointJSON
	if err := json.Unmarshal([]byte(commitmentsJSON), &commitments); err != nil {
		return fmt.Errorf("impegni non validi: %v", err)
	}
	if len(commitments) != RevealThreshold {
		return fmt.Errorf("attesi %d impegni (grado t-1), ricevuti %d", RevealThreshold, len(commitments))
	}
	for i, c := range commitments {
		p, err := parsePoint(c)
		if err != nil {
			return fmt.Errorf("impegno %d: %v", i, err)
		}
		if p.IsInfinity() || !bjInSubgroup(p) {
			return fmt.Errorf("impegno %d: punto non valido o fuori dal sottogruppo", i)
		}
	}

	if _, err := putJSON(ctx, prefixDKG+validator, DKGContribution{ObjectType: "dkg_contribution",
		Validator: validator, ShareIndex: ValidatorShareIndex[validator], Commitments: commitments}); err != nil {
		return err
	}

	// Se tutti gli altri validatori hanno gia' contribuito, calcola PK.
	pk, _ := parsePoint(commitments[0])
	for _, v := range RoleValidator {
		if v == validator {
			continue
		}
		var c DKGContribution
		exists, err := readJSON(ctx, prefixDKG+v, &c)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
		a0, err := parsePoint(c.Commitments[0])
		if err != nil {
			return err
		}
		pk = bjAdd(pk, a0)
	}
	keyJSON, err := putJSON(ctx, keyConsortiumPK, ConsortiumKey{ObjectType: "consortium_key",
		PK: pk.JSON(), Threshold: RevealThreshold, Validators: NumValidators})
	if err != nil {
		return err
	}
	return ctx.GetStub().SetEvent("ConsortiumKeyGenerated", keyJSON)
}

// GetDKGCommitments restituisce i contributi pubblici al DKG (per la verifica
// di Feldman delle quote ricevute da ciascun validatore).
func (s *SmartContract) GetDKGCommitments(ctx contractapi.TransactionContextInterface) ([]DKGContribution, error) {
	out := []DKGContribution{}
	for _, v := range RoleValidator {
		var c DKGContribution
		exists, err := readJSON(ctx, prefixDKG+v, &c)
		if err != nil {
			return nil, err
		}
		if exists {
			out = append(out, c)
		}
	}
	return out, nil
}

// GetConsortiumKey restituisce la chiave pubblica di soglia.
func (s *SmartContract) GetConsortiumKey(ctx contractapi.TransactionContextInterface) (*ConsortiumKey, error) {
	var k ConsortiumKey
	exists, err := readJSON(ctx, keyConsortiumPK, &k)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("chiave di soglia del consorzio non ancora generata (DKG non concluso)")
	}
	return &k, nil
}

func readConsortiumKey(ctx contractapi.TransactionContextInterface) (Point, error) {
	var k ConsortiumKey
	exists, err := readJSON(ctx, keyConsortiumPK, &k)
	if err != nil {
		return Point{}, err
	}
	if !exists {
		return Point{}, fmt.Errorf("ACCESSO NEGATO: chiave di soglia del consorzio non ancora generata (DKG non concluso)")
	}
	return parsePoint(k.PK)
}

// ============================================================================
// Misconduct e reveal
// ============================================================================

// WitnessMisconduct firma un report di misconduct su un'autenticazione
// (identificata dal suo nullifier). La prima firma crea il report, le
// successive lo confermano; servono MinWitnesses identita' RSU distinte.
func (s *SmartContract) WitnessMisconduct(ctx contractapi.TransactionContextInterface,
	reportID string, nullifier string, evidence string) error {
	if _, err := requireRole(ctx, RoleWitness, "WitnessMisconduct"); err != nil {
		return err
	}
	witness, err := ctx.GetClientIdentity().GetID()
	if err != nil {
		return fmt.Errorf("impossibile leggere l'identita' del testimone: %v", err)
	}
	if reportID == "" || evidence == "" {
		return fmt.Errorf("reportID ed evidence sono obbligatori")
	}
	n, err := canonicalField(nullifier)
	if err != nil {
		return fmt.Errorf("nullifier non valido: %v", err)
	}
	if exists, err := readJSON(ctx, prefixNullifier+n, &NullifierRegistro{}); err != nil || !exists {
		if err != nil {
			return err
		}
		return fmt.Errorf("nessuna autenticazione registrata con il nullifier %s", nullifier)
	}

	var r MisconductReport
	exists, err := readJSON(ctx, prefixReport+reportID, &r)
	if err != nil {
		return err
	}
	if !exists {
		now, err := txTime(ctx)
		if err != nil {
			return err
		}
		r = MisconductReport{ObjectType: "misconduct_report", ReportID: reportID, Nullifier: n,
			Evidence: evidence, CreatedAt: now}
	} else {
		if r.Nullifier != n || r.Evidence != evidence {
			return fmt.Errorf("il report %s riguarda un'altra autenticazione o un'altra evidenza", reportID)
		}
		for _, w := range r.Witnesses {
			if w == witness {
				return fmt.Errorf("questo testimone ha gia' firmato il report %s", reportID)
			}
		}
	}
	r.Witnesses = append(r.Witnesses, witness)
	_, err = putJSON(ctx, prefixReport+reportID, r)
	return err
}

// ReadAuthentication restituisce un'autenticazione registrata (messaggio,
// id_evento, radice, cifratura dell'identita'): e' cio' che il testimone
// controlla prima di firmare un report.
func (s *SmartContract) ReadAuthentication(ctx contractapi.TransactionContextInterface, nullifier string) (*NullifierRegistro, error) {
	n, err := canonicalField(nullifier)
	if err != nil {
		return nil, fmt.Errorf("nullifier non valido: %v", err)
	}
	var rec NullifierRegistro
	exists, err := readJSON(ctx, prefixNullifier+n, &rec)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("nessuna autenticazione registrata con il nullifier %s", nullifier)
	}
	return &rec, nil
}

// ReadMisconductReport restituisce un report di misconduct.
func (s *SmartContract) ReadMisconductReport(ctx contractapi.TransactionContextInterface, reportID string) (*MisconductReport, error) {
	var r MisconductReport
	exists, err := readJSON(ctx, prefixReport+reportID, &r)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("report %s inesistente", reportID)
	}
	return &r, nil
}

// RequestReveal apre la de-anonimizzazione dell'autenticazione oggetto di un
// report confermato da almeno MinWitnesses testimoni. Nel prototipo la Law
// Enforcement e' l'organizzazione RoleLawEnforcement: la firma della
// transazione, verificata da Fabric, vale come firma di LE.
func (s *SmartContract) RequestReveal(ctx contractapi.TransactionContextInterface, requestID string, reportID string) error {
	requester, err := requireRole(ctx, RoleLawEnforcement, "RequestReveal")
	if err != nil {
		return err
	}
	if requestID == "" {
		return fmt.Errorf("requestID obbligatorio")
	}
	if exists, err := readJSON(ctx, prefixReveal+requestID, &RevealRequest{}); err != nil || exists {
		if err != nil {
			return err
		}
		return fmt.Errorf("reveal request %s already exists", requestID)
	}
	report, err := s.ReadMisconductReport(ctx, reportID)
	if err != nil {
		return err
	}
	if len(report.Witnesses) < MinWitnesses {
		return fmt.Errorf("ACCESSO NEGATO: il report %s ha %d testimoni, ne servono almeno %d",
			reportID, len(report.Witnesses), MinWitnesses)
	}
	var auth NullifierRegistro
	if _, err := readJSON(ctx, prefixNullifier+report.Nullifier, &auth); err != nil {
		return err
	}
	now, err := txTime(ctx)
	if err != nil {
		return err
	}
	reqJSON, err := putJSON(ctx, prefixReveal+requestID, RevealRequest{
		ObjectType: "reveal_request", RequestID: requestID, ReportID: reportID,
		Nullifier: report.Nullifier, C1: auth.C1, C2: auth.C2,
		RequestedBy: requester, CreatedAt: now, Partials: map[string]PointJSON{}, Status: "PENDING",
	})
	if err != nil {
		return err
	}
	return ctx.GetStub().SetEvent("RevealRequestEmitted", reqJSON)
}

// SubmitPartialDecryption: il validatore chiamante pubblica D_j = s_j * C1.
// Ogni contributo e' salvato con una chiave propria e la richiesta non viene
// modificata: cosi' i validatori possono rispondere in parallelo senza che le
// loro transazioni entrino in conflitto (MVCC) sullo stesso record.
func (s *SmartContract) SubmitPartialDecryption(ctx contractapi.TransactionContextInterface,
	requestID string, partialJSON string) error {
	validator, err := requireRole(ctx, RoleValidator, "SubmitPartialDecryption")
	if err != nil {
		return err
	}
	var req RevealRequest
	exists, err := readJSON(ctx, prefixReveal+requestID, &req)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("reveal request %s does not exist", requestID)
	}
	if req.Status != "PENDING" {
		return fmt.Errorf("reveal request %s is no longer pending", requestID)
	}
	key := partialKey(requestID, validator)
	if existing, err := ctx.GetStub().GetState(key); err != nil || existing != nil {
		if err != nil {
			return err
		}
		return fmt.Errorf("validator %s has already submitted a partial decryption for this request", validator)
	}
	d, err := parsePointString(partialJSON)
	if err != nil {
		return err
	}
	if !bjInSubgroup(d) {
		return fmt.Errorf("decifratura parziale non valida: punto fuori dal sottogruppo")
	}
	pj, err := putJSON(ctx, key, d.JSON())
	if err != nil {
		return err
	}
	return ctx.GetStub().SetEvent("PartialDecryptionSubmitted", pj)
}

func partialKey(requestID, validator string) string {
	return prefixReveal + requestID + "_partial_" + validator
}

// collectPartials legge i contributi gia' pubblicati per una richiesta.
func collectPartials(ctx contractapi.TransactionContextInterface, requestID string) (map[string]PointJSON, error) {
	out := map[string]PointJSON{}
	for _, v := range RoleValidator {
		var pj PointJSON
		exists, err := readJSON(ctx, partialKey(requestID, v), &pj)
		if err != nil {
			return nil, err
		}
		if exists {
			out[v] = pj
		}
	}
	return out, nil
}

// FinalizeReveal combina le decifrature parziali quando sono almeno
// RevealThreshold e identifica il veicolo (finalizeReveal della proposta).
// Autorizzati: le organizzazioni del consorzio.
func (s *SmartContract) FinalizeReveal(ctx contractapi.TransactionContextInterface, requestID string) error {
	if _, err := requireRole(ctx, RoleValidator, "FinalizeReveal"); err != nil {
		return err
	}
	var req RevealRequest
	exists, err := readJSON(ctx, prefixReveal+requestID, &req)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("reveal request %s does not exist", requestID)
	}
	if req.Status != "PENDING" {
		return fmt.Errorf("reveal request %s is no longer pending", requestID)
	}
	partials, err := collectPartials(ctx, requestID)
	if err != nil {
		return err
	}
	if len(partials) < RevealThreshold {
		return fmt.Errorf("servono almeno %d decifrature parziali, presenti %d", RevealThreshold, len(partials))
	}
	req.Partials = partials
	if err := combineAndReveal(ctx, &req); err != nil {
		return err
	}
	reqJSON, err := putJSON(ctx, prefixReveal+requestID, req)
	if err != nil {
		return err
	}
	return ctx.GetStub().SetEvent("RevealCompleted", reqJSON)
}

// combineAndReveal: K = sum lambda_j * D_j (Lagrange in 0 mod l), foglia = C2 - Poseidon(K).
func combineAndReveal(ctx contractapi.TransactionContextInterface, req *RevealRequest) error {
	xs := map[string]*big.Int{}
	for v := range req.Partials {
		xs[v] = big.NewInt(int64(ValidatorShareIndex[v]))
	}
	k := bjInfinity()
	for v, xi := range xs {
		num, den := big.NewInt(1), big.NewInt(1)
		for w, xj := range xs {
			if w == v {
				continue
			}
			num.Mul(num, new(big.Int).Neg(xj)).Mod(num, bjOrder)
			den.Mul(den, new(big.Int).Sub(xi, xj)).Mod(den, bjOrder)
		}
		lambda := num.Mul(num, new(big.Int).ModInverse(den, bjOrder))
		lambda.Mod(lambda, bjOrder)
		d, err := parsePoint(req.Partials[v])
		if err != nil {
			return err
		}
		k = bjAdd(k, bjMul(lambda, d))
	}
	leaf := new(big.Int).Sub(mustBig(req.C2), Poseidon2(k.X, k.Y))
	leaf = modP(leaf)

	idBytes, err := ctx.GetStub().GetState(prefixCommit + leaf.String())
	if err != nil {
		return err
	}
	if idBytes == nil {
		req.Status = "FAILED"
		return nil
	}
	vehicle, err := (&SmartContract{}).ReadVehicle(ctx, string(idBytes))
	if err != nil {
		return err
	}
	req.Status = "REVEALED"
	req.RevealedVehicle = vehicle.IDVeicolo
	req.RegisteredBy = vehicle.RegisteredBy
	return nil
}

// ReadRevealRequest restituisce lo stato di una richiesta di reveal.
func (s *SmartContract) ReadRevealRequest(ctx contractapi.TransactionContextInterface, requestID string) (*RevealRequest, error) {
	var r RevealRequest
	exists, err := readJSON(ctx, prefixReveal+requestID, &r)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("reveal request %s does not exist", requestID)
	}
	if r.Status == "PENDING" {
		partials, err := collectPartials(ctx, requestID)
		if err != nil {
			return nil, err
		}
		r.Partials = partials
	}
	if r.Partials == nil {
		r.Partials = map[string]PointJSON{}
	}
	return &r, nil
}
