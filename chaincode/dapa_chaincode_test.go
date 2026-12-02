package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang/protobuf/proto"
	"github.com/hyperledger/fabric-chaincode-go/shimtest"
	"github.com/hyperledger/fabric-contract-api-go/contractapi"
	"github.com/hyperledger/fabric-protos-go/msp"
)

// ---------------------------------------------------------------------------
// Infrastruttura di test: MockStub + identita' X.509 sintetiche per ogni org
// ---------------------------------------------------------------------------

func makeIdentity(t *testing.T, mspID, ou string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: fmt.Sprintf("%s%d@%s", ou, time.Now().UnixNano(), mspID), OrganizationalUnit: []string{ou}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sid, err := proto.Marshal(&msp.SerializedIdentity{Mspid: mspID, IdBytes: certPEM})
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

type env struct {
	t     *testing.T
	stub  *shimtest.MockStub
	ids   map[string][]byte
	txSeq int
}

func newEnv(t *testing.T) *env {
	cc, err := contractapi.NewChaincode(new(SmartContract))
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, stub: shimtest.NewMockStub("dapa", cc), ids: map[string][]byte{}}
	for _, m := range []string{MspRSU, MspManufA, MspManufB, MspTransport, "IntruderMSP"} {
		e.ids[m+"/client"] = makeIdentity(t, m, "client")
		e.ids[m+"/client2"] = makeIdentity(t, m, "client")
		e.ids[m+"/admin"] = makeIdentity(t, m, "admin")
	}
	return e
}

// call invoca una funzione del chaincode come l'identita' indicata ("Org/ruolo").
func (e *env) call(as, fn string, args ...string) (string, error) {
	e.txSeq++
	e.stub.Creator = e.ids[as]
	a := [][]byte{[]byte(fn)}
	for _, x := range args {
		a = append(a, []byte(x))
	}
	res := e.stub.MockInvoke(fmt.Sprintf("tx%d", e.txSeq), a)
	if res.Status != 200 {
		return "", fmt.Errorf("%s", res.Message)
	}
	return string(res.Payload), nil
}

func (e *env) mustOK(as, fn string, args ...string) string {
	e.t.Helper()
	out, err := e.call(as, fn, args...)
	if err != nil {
		e.t.Fatalf("%s come %s: errore inatteso: %v", fn, as, err)
	}
	return out
}

func (e *env) mustFail(contains, as, fn string, args ...string) {
	e.t.Helper()
	_, err := e.call(as, fn, args...)
	if err == nil {
		e.t.Fatalf("%s come %s: doveva fallire ma e' riuscita", fn, as)
	}
	if contains != "" && !strings.Contains(err.Error(), contains) {
		e.t.Fatalf("%s come %s: errore %q, atteso che contenesse %q", fn, as, err.Error(), contains)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ---------------------------------------------------------------------------
// Fixture: prova reale del circuito (altezza 4) generata con ZoKrates 0.8.8.
// Albero con 3 veicoli (sk 111, 222, 333); la prova e' del veicolo in
// posizione 2, con id_evento 4242, cifrata sotto la chiave del DKG di fixture.
// ---------------------------------------------------------------------------

const testHeight = "4"

// Le prove di fixture hanno un timestamp fisso nel passato: nei test la
// finestra di validita' viene allargata (il test sulla scadenza la ripristina).
func TestMain(m *testing.M) {
	maxProofAge = 1 << 40
	os.Exit(m.Run())
}

type accFixture struct {
	Message     string                 `json:"message"`
	Timestamp   int64                  `json:"timestamp"`
	IDEvento    string                 `json:"id_evento"`
	SK          string                 `json:"sk"`
	LeafIndex   int                    `json:"leaf_index"`
	SKs         []string               `json:"sks"`
	PK          PointJSON              `json:"pk"`
	Shares      map[string]string      `json:"shares"`
	Commitments [][]PointJSON          `json:"commitments"`
	Extra       map[string]interface{} `json:"-"`
}

func loadAcc(t *testing.T) accFixture {
	var f accFixture
	if err := json.Unmarshal([]byte(readFile(t, "testdata/accountability_fixture.json")), &f); err != nil {
		t.Fatal(err)
	}
	fixtureCache = &f
	return f
}

func leafOf(sk string) string { return Poseidon2(mustBig(sk), big.NewInt(0)).String() }

func randomLeaf() string {
	n, _ := rand.Int(rand.Reader, bn254FieldModulus)
	return Poseidon2(n, big.NewInt(0)).String()
}

var validatorOrder = []string{MspRSU, MspManufA, MspManufB, MspTransport}

func (e *env) initTrees(heights ...int) {
	for _, h := range heights {
		e.mustOK(MspTransport+"/admin", "InitMerkleTree", fmt.Sprint(h))
	}
}

func (e *env) register(id, leaf string) {
	e.t.Helper()
	e.mustOK(MspManufA+"/client", "RegisterVehicle", id, leaf)
}

func (e *env) treeRoot(h int) string {
	var m TreeMeta
	_ = json.Unmarshal([]byte(e.mustOK(MspRSU+"/client", "GetTreeInfo", fmt.Sprint(h))), &m)
	return m.Root
}

// runDKG: ogni validatore invia gli impegni di Feldman della fixture.
func (e *env) runDKG(f accFixture) {
	e.t.Helper()
	for i, v := range validatorOrder {
		c, _ := json.Marshal(f.Commitments[i])
		e.mustOK(v+"/client", "SubmitDKGCommitments", string(c))
	}
}

// setupAuth: albero di altezza 4 con i 3 veicoli della fixture, VK e DKG pronti.
func setupAuth(t *testing.T) (*env, string, *ProofJSON) {
	e := newEnv(t)
	f := fx(t)
	proofStr := readFile(t, "testdata/proof_h4.json")
	var p ProofJSON
	if err := json.Unmarshal([]byte(proofStr), &p); err != nil {
		t.Fatal(err)
	}
	e.initTrees(4)
	e.mustOK(MspTransport+"/admin", "SetVerificationKey", testHeight, readFile(t, "testdata/vk_h4.json"))
	e.runDKG(f)
	for i, sk := range f.SKs {
		e.register(fmt.Sprintf("V%d", i), leafOf(sk))
	}
	return e, proofStr, &p
}

var fixtureCache *accFixture

func fx(t *testing.T) accFixture {
	if fixtureCache == nil {
		f := loadAcc(t)
		fixtureCache = &f
	}
	return *fixtureCache
}

func verifyArgs(proof string, p *ProofJSON) []string {
	f := fixtureCache
	return []string{proof, f.Message, p.Inputs[InputIdxNullifier], p.Inputs[InputIdxRoot], fmt.Sprint(f.Timestamp), testHeight}
}

func verify(e *env, proof string, p *ProofJSON) (string, error) {
	return e.call(MspRSU+"/client", "VerifyProof", verifyArgs(proof, p)...)
}

// ---------------------------------------------------------------------------
// Poseidon e albero Merkle (punto 2)
// ---------------------------------------------------------------------------

func TestPoseidon_MatchesZoKrates(t *testing.T) {
	if got := Poseidon2(big.NewInt(1), big.NewInt(2)).String(); got != "7853200120776062878684798364095072458815029376092732009249414926327459813530" {
		t.Fatalf("Poseidon(1,2) errato: %s", got)
	}
	// Valori calcolati da ZoKrates (witness di prove reali, percorso con fratelli a 0)
	var raw map[string]string
	_ = json.Unmarshal([]byte(readFile(t, "testdata/poseidon_vectors.json")), &raw)
	for _, h := range []int{8, 16} {
		sk := mustBig(raw[fmt.Sprintf("sk_h%d", h)])
		if got := Poseidon2(sk, big.NewInt(999)).String(); got != raw[fmt.Sprintf("nullifier_h%d", h)] {
			t.Fatalf("nullifier altezza %d errato", h)
		}
		cur := Poseidon2(sk, big.NewInt(0))
		for i := 0; i < h; i++ {
			cur = Poseidon2(cur, big.NewInt(0))
		}
		if cur.String() != raw[fmt.Sprintf("root_h%d", h)] {
			t.Fatalf("radice altezza %d errata", h)
		}
	}
}

func TestTree_OnChainRootEqualsCircuitRoot(t *testing.T) {
	e, _, p := setupAuth(t)
	root, _ := canonicalField(p.Inputs[InputIdxRoot])
	if got := e.treeRoot(4); got != root {
		t.Fatalf("radice on-chain %s diversa dalla radice della prova %s", got, root)
	}
}

// recomputeRoot ricalcola la radice da un percorso come fa il circuito.
func recomputeRoot(p MerkleProof) string {
	cur := mustBig(p.Leaf)
	for i, s := range p.Siblings {
		if p.PathBits[i] {
			cur = Poseidon2(mustBig(s), cur)
		} else {
			cur = Poseidon2(cur, mustBig(s))
		}
	}
	return cur.String()
}

func TestTree_PathsOfAllLeavesAreValid(t *testing.T) {
	e := newEnv(t)
	e.initTrees(8)
	leaves := []string{}
	for i := 0; i < 7; i++ {
		l := randomLeaf()
		leaves = append(leaves, l)
		e.register(fmt.Sprintf("V%d", i), l)
	}
	root := e.treeRoot(8)
	for i, l := range leaves {
		var p MerkleProof
		_ = json.Unmarshal([]byte(e.mustOK(MspRSU+"/client", "GetMerkleProof", "8", fmt.Sprint(i))), &p)
		if p.Leaf != l || p.Root != root || recomputeRoot(p) != root {
			t.Fatalf("percorso della foglia %d non valido", i)
		}
	}
}

func TestTree_BatchEqualsSequential(t *testing.T) {
	leaves := []string{randomLeaf(), randomLeaf(), randomLeaf(), randomLeaf(), randomLeaf()}

	seq := newEnv(t)
	seq.initTrees(8, 16)
	for i, l := range leaves {
		seq.register(fmt.Sprintf("V%d", i), l)
	}

	bat := newEnv(t)
	bat.initTrees(8, 16)
	var batch []VehicleRegistration
	for i, l := range leaves {
		batch = append(batch, VehicleRegistration{fmt.Sprintf("V%d", i), l})
	}
	b, _ := json.Marshal(batch)
	if out := bat.mustOK(MspManufB+"/client", "RegisterVehiclesBatch", string(b)); out != "5" {
		t.Fatalf("attesi 5 veicoli registrati, ottenuto %s", out)
	}
	for _, h := range []int{8, 16} {
		if seq.treeRoot(h) != bat.treeRoot(h) {
			t.Fatalf("altezza %d: radice del batch diversa da quella sequenziale", h)
		}
	}
}

func TestTree_RegistrationRules(t *testing.T) {
	e := newEnv(t)
	l := randomLeaf()
	e.mustFail("nessun albero", MspManufA+"/client", "RegisterVehicle", "V1", l)
	e.initTrees(8)
	e.register("V1", l)
	e.mustFail("commitment", MspManufA+"/client", "RegisterVehicle", "V2", l)
	e.mustFail("riservato", MspManufA+"/client", "RegisterVehicle", "V3", "0")
	e.mustFail("gia' veicoli registrati", MspTransport+"/admin", "InitMerkleTree", "16")
	f := newEnv(t)
	f.mustFail("ACCESSO NEGATO", MspRSU+"/admin", "InitMerkleTree", "8")
	f.mustFail("admin", MspTransport+"/client", "InitMerkleTree", "8")
}

func TestTree_FullTreeRejectsRegistration(t *testing.T) {
	e := newEnv(t)
	e.initTrees(1) // 2 foglie
	e.register("V1", randomLeaf())
	e.register("V2", randomLeaf())
	e.mustFail("pieno", MspManufA+"/client", "RegisterVehicle", "V3", randomLeaf())
}

// ---------------------------------------------------------------------------
// Autenticazione end-to-end con una prova reale di ZoKrates
// ---------------------------------------------------------------------------

func TestVerifyProof_HonestFlow(t *testing.T) {
	e, proof, p := setupAuth(t)
	if out, err := verify(e, proof, p); err != nil || out != "true" {
		t.Fatalf("verifica onesta fallita: %v %s", err, out)
	}
	if _, err := verify(e, proof, p); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("il replay doveva essere bloccato: %v", err)
	}
}

func TestVerifyProof_RequiresConsortiumKey(t *testing.T) {
	// Senza DKG concluso non si autentica nessuno: il veicolo non sarebbe rintracciabile.
	f := loadAcc(t)
	e := newEnv(t)
	e.initTrees(4)
	e.mustOK(MspTransport+"/admin", "SetVerificationKey", testHeight, readFile(t, "testdata/vk_h4.json"))
	for i, sk := range f.SKs {
		e.register(fmt.Sprintf("V%d", i), leafOf(sk))
	}
	proof := readFile(t, "testdata/proof_h4.json")
	var p ProofJSON
	_ = json.Unmarshal([]byte(proof), &p)
	e.mustFail("DKG non concluso", MspRSU+"/client", "VerifyProof", verifyArgs(proof, &p)...)
}

func TestVerifyProof_WrongConsortiumKeyRejected(t *testing.T) {
	// Prova cifrata sotto una chiave diversa da quella del consorzio: rifiutata.
	f := loadAcc(t)
	e := newEnv(t)
	e.initTrees(4)
	e.mustOK(MspTransport+"/admin", "SetVerificationKey", testHeight, readFile(t, "testdata/vk_h4.json"))
	for _, v := range validatorOrder { // DKG con impegni diversi da quelli della fixture
		var c []PointJSON
		for k := 0; k < RevealThreshold; k++ {
			s, _ := rand.Int(rand.Reader, bjOrder)
			c = append(c, bjMul(s, bjG).JSON())
		}
		b, _ := json.Marshal(c)
		e.mustOK(v+"/client", "SubmitDKGCommitments", string(b))
	}
	for i, sk := range f.SKs {
		e.register(fmt.Sprintf("V%d", i), leafOf(sk))
	}
	proof := readFile(t, "testdata/proof_h4.json")
	var p ProofJSON
	_ = json.Unmarshal([]byte(proof), &p)
	e.mustFail("chiave pubblica di soglia", MspRSU+"/client", "VerifyProof", verifyArgs(proof, &p)...)
}

func TestVerifyProof_OldRootValidAfterNewRegistrations(t *testing.T) {
	e, proof, p := setupAuth(t)
	e.register("ALTRO_1", randomLeaf())
	e.register("ALTRO_2", randomLeaf())
	e.mustOK(MspRSU+"/client", "VerifyProof", verifyArgs(proof, p)...)
}

func TestVerifyProof_RootsInvalidAfterRevocation(t *testing.T) {
	e, proof, p := setupAuth(t)
	e.register("ALTRO", randomLeaf())
	e.mustOK(MspTransport+"/client", "RevokeVehicle", "V0")
	if _, err := verify(e, proof, p); err == nil || !strings.Contains(err.Error(), "precede una revoca") {
		t.Fatalf("le radici precedenti alla revoca dovevano essere invalide: %v", err)
	}
}

func TestVerifyProof_RevokedVehicleLeafIsZero(t *testing.T) {
	e, _, _ := setupAuth(t)
	e.mustOK(MspTransport+"/client", "RevokeVehicle", "V2")
	var mp MerkleProof
	_ = json.Unmarshal([]byte(e.mustOK(MspRSU+"/client", "GetMerkleProof", testHeight, "2")), &mp)
	if mp.Leaf != "0" {
		t.Fatalf("la foglia del veicolo revocato deve valere 0, vale %s", mp.Leaf)
	}
}

func TestVerifyProof_ProofOnForeignTreeRejected(t *testing.T) {
	// Prova valida ma veicoli non registrati: la radice non esiste on-chain.
	f := loadAcc(t)
	e := newEnv(t)
	e.initTrees(4)
	e.mustOK(MspTransport+"/admin", "SetVerificationKey", testHeight, readFile(t, "testdata/vk_h4.json"))
	e.runDKG(f)
	e.register("ALTRO", randomLeaf())
	proof := readFile(t, "testdata/proof_h4.json")
	var p ProofJSON
	_ = json.Unmarshal([]byte(proof), &p)
	if _, err := verify(e, proof, &p); err == nil || !strings.Contains(err.Error(), "non è registrata") {
		t.Fatalf("la prova su un albero non registrato doveva fallire: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Punto critico 1: legame tra prova e argomenti
// ---------------------------------------------------------------------------

func TestVerifyProof_DecimalAndHexAreEquivalent(t *testing.T) {
	e, proof, p := setupAuth(t)
	nullDec, _ := canonicalField(p.Inputs[InputIdxNullifier])
	rootDec, _ := canonicalField(p.Inputs[InputIdxRoot])
	f := fx(t)
	e.mustOK(MspRSU+"/client", "VerifyProof", proof, f.Message, nullDec, rootDec, fmt.Sprint(f.Timestamp), testHeight)
}

func TestVerifyProof_RootSubstitutionAttack(t *testing.T) {
	e, proof, p := setupAuth(t)
	e.register("ALTRO", randomLeaf())
	current := e.treeRoot(4)
	f := fx(t)
	e.mustFail("merkleRoot non corrisponde", MspRSU+"/client", "VerifyProof",
		proof, f.Message, p.Inputs[InputIdxNullifier], current, fmt.Sprint(f.Timestamp), testHeight)
}

func TestVerifyProof_NullifierSubstitutionAttack(t *testing.T) {
	e, proof, p := setupAuth(t)
	f := fx(t)
	e.mustFail("nullifier non corrisponde", MspRSU+"/client", "VerifyProof",
		proof, f.Message, "0x1234", p.Inputs[InputIdxRoot], fmt.Sprint(f.Timestamp), testHeight)
}

func TestVerifyProof_MessageSubstitutionAttack(t *testing.T) {
	// Una prova valida non puo' essere riusata per autenticare un altro messaggio.
	e, proof, p := setupAuth(t)
	f := fx(t)
	e.mustFail("messaggio/timestamp", MspRSU+"/client", "VerifyProof",
		proof, "DENM: strada libera, nessun pericolo", p.Inputs[InputIdxNullifier], p.Inputs[InputIdxRoot],
		fmt.Sprint(f.Timestamp), testHeight)
}

func TestVerifyProof_TimestampSubstitutionAttack(t *testing.T) {
	// Il timestamp e' dentro id_evento: non si puo' "ringiovanire" una prova vecchia.
	e, proof, p := setupAuth(t)
	f := fx(t)
	e.mustFail("messaggio/timestamp", MspRSU+"/client", "VerifyProof",
		proof, f.Message, p.Inputs[InputIdxNullifier], p.Inputs[InputIdxRoot],
		fmt.Sprint(time.Now().Unix()), testHeight)
}

func TestEventID_MatchesClientAndProof(t *testing.T) {
	f := fx(t)
	if got := EventID(f.Message, f.Timestamp).String(); got != f.IDEvento {
		t.Fatalf("EventID %s diverso da quello calcolato dal client %s", got, f.IDEvento)
	}
	var p ProofJSON
	_ = json.Unmarshal([]byte(readFile(t, "testdata/proof_h4.json")), &p)
	ev, _ := canonicalField(p.Inputs[InputIdxEvento])
	if ev != f.IDEvento {
		t.Fatal("l'id_evento della prova non corrisponde al messaggio di fixture")
	}
}

func TestVerifyProof_NullifierMalleabilityAttack(t *testing.T) {
	e, proof, p := setupAuth(t)
	e.mustOK(MspRSU+"/client", "VerifyProof", verifyArgs(proof, p)...)

	n, _ := new(big.Int).SetString(strings.TrimPrefix(p.Inputs[InputIdxNullifier], "0x"), 16)
	n.Add(n, bn254FieldModulus)
	var mal ProofJSON
	_ = json.Unmarshal([]byte(proof), &mal)
	mal.Inputs[InputIdxNullifier] = "0x" + n.Text(16)
	malStr, _ := json.Marshal(mal)
	f := fx(t)
	e.mustFail("fuori dal range", MspRSU+"/client", "VerifyProof",
		string(malStr), f.Message, mal.Inputs[InputIdxNullifier], p.Inputs[InputIdxRoot], fmt.Sprint(f.Timestamp), testHeight)
}

func TestVerifyProof_TamperedProofRejected(t *testing.T) {
	e, proof, p := setupAuth(t)
	var bad ProofJSON
	_ = json.Unmarshal([]byte(proof), &bad)
	bad.Proof.C, bad.Proof.A = bad.Proof.A, bad.Proof.C
	badStr, _ := json.Marshal(bad)
	e.mustFail("non è valida", MspRSU+"/client", "VerifyProof", verifyArgs(string(badStr), p)...)
}

func TestVerifyProof_TamperedCiphertextRejected(t *testing.T) {
	// Sostituire la cifratura dell'identita' invalida la prova Groth16.
	e, proof, p := setupAuth(t)
	var bad ProofJSON
	_ = json.Unmarshal([]byte(proof), &bad)
	bad.Inputs[InputIdxC2] = "0x01"
	badStr, _ := json.Marshal(bad)
	e.mustFail("non è valida", MspRSU+"/client", "VerifyProof", verifyArgs(string(badStr), p)...)
}

func TestVerifyProof_NoFallbackVerificationKey(t *testing.T) {
	f := loadAcc(t)
	e := newEnv(t)
	e.initTrees(4)
	e.runDKG(f)
	for i, sk := range f.SKs {
		e.register(fmt.Sprintf("V%d", i), leafOf(sk))
	}
	proof := readFile(t, "testdata/proof_h4.json")
	var p ProofJSON
	_ = json.Unmarshal([]byte(proof), &p)
	e.mustFail("nessuna verification key", MspRSU+"/client", "VerifyProof", verifyArgs(proof, &p)...)
}

func TestVerifyProof_ExpiredTimestamp(t *testing.T) {
	// La prova di fixture ha un timestamp nel passato: con la finestra reale
	// di 10 minuti deve risultare scaduta.
	e, proof, p := setupAuth(t)
	maxProofAge = 600
	defer func() { maxProofAge = 1 << 40 }()
	e.mustFail("scaduta", MspRSU+"/client", "VerifyProof", verifyArgs(proof, p)...)
}

func TestVerifyProof_StoresMessage(t *testing.T) {
	// Il testimone legge on-chain quale messaggio e' stato autenticato.
	e, proof, p := setupAuth(t)
	e.mustOK(MspRSU+"/client", "VerifyProof", verifyArgs(proof, p)...)
	var rec NullifierRegistro
	_ = json.Unmarshal([]byte(e.mustOK(MspRSU+"/client", "ReadAuthentication", p.Inputs[InputIdxNullifier])), &rec)
	if rec.Message != fx(t).Message || rec.IDEvento != fx(t).IDEvento {
		t.Fatalf("autenticazione registrata errata: %+v", rec)
	}
	e.mustFail("nessuna autenticazione", MspRSU+"/client", "ReadAuthentication", "0x1234")
}

// ---------------------------------------------------------------------------
// Punto 3: DKG, misconduct e reveal a soglia
// ---------------------------------------------------------------------------

func TestDKG_PublicKeyAndRules(t *testing.T) {
	f := loadAcc(t)
	e := newEnv(t)
	e.mustFail("DKG non concluso", MspRSU+"/client", "GetConsortiumKey")
	c0, _ := json.Marshal(f.Commitments[0])
	e.mustFail("ACCESSO NEGATO", "IntruderMSP/client", "SubmitDKGCommitments", string(c0))
	e.mustFail("attesi 3 impegni", MspRSU+"/client", "SubmitDKGCommitments", `[["0","1"]]`)
	bad, _ := json.Marshal([]PointJSON{{"1", "2"}, {"3", "4"}, {"5", "6"}})
	e.mustFail("non valido", MspRSU+"/client", "SubmitDKGCommitments", string(bad))
	e.mustOK(MspRSU+"/client", "SubmitDKGCommitments", string(c0))
	e.mustFail("gia' inviato", MspRSU+"/admin", "SubmitDKGCommitments", string(c0))
	for i := 1; i < 4; i++ {
		c, _ := json.Marshal(f.Commitments[i])
		e.mustOK(validatorOrder[i]+"/client", "SubmitDKGCommitments", string(c))
	}
	var k ConsortiumKey
	_ = json.Unmarshal([]byte(e.mustOK(MspRSU+"/client", "GetConsortiumKey")), &k)
	if k.PK != f.PK {
		t.Fatalf("chiave del consorzio %v diversa da quella attesa %v", k.PK, f.PK)
	}
	e.mustFail("gia' concluso", MspRSU+"/client", "SubmitDKGCommitments", string(c0))
}

// authenticatedEnv: autenticazione onesta registrata on-chain.
func authenticatedEnv(t *testing.T) (*env, *ProofJSON, accFixture) {
	e, proof, p := setupAuth(t)
	e.mustOK(MspRSU+"/client", "VerifyProof", verifyArgs(proof, p)...)
	return e, p, loadAcc(t)
}

func partial(f accFixture, p *ProofJSON, validator string) string {
	share := mustBig(f.Shares[fmt.Sprint(ValidatorShareIndex[validator])])
	c1x, _ := canonicalField(p.Inputs[InputIdxC1X])
	c1y, _ := canonicalField(p.Inputs[InputIdxC1Y])
	d := bjMul(share, Point{mustBig(c1x), mustBig(c1y)})
	b, _ := json.Marshal(d.JSON())
	return string(b)
}

func readReveal(e *env, id string) RevealRequest {
	var r RevealRequest
	_ = json.Unmarshal([]byte(e.mustOK(MspTransport+"/client", "ReadRevealRequest", id)), &r)
	return r
}

func TestAccountability_EndToEndReveal(t *testing.T) {
	e, p, f := authenticatedEnv(t)
	null := p.Inputs[InputIdxNullifier]

	// Due RSU distinte firmano il report; LE apre la richiesta
	e.mustOK(MspRSU+"/client", "WitnessMisconduct", "REP1", null, "falso allarme frenata")
	e.mustFail("almeno 2", MspTransport+"/client", "RequestReveal", "REQ1", "REP1")
	e.mustOK(MspRSU+"/client2", "WitnessMisconduct", "REP1", null, "falso allarme frenata")
	e.mustOK(MspTransport+"/client", "RequestReveal", "REQ1", "REP1")

	// Due validatori su 3 necessari: nessuna informazione
	e.mustOK(MspRSU+"/client", "SubmitPartialDecryption", "REQ1", partial(f, p, MspRSU))
	e.mustOK(MspManufB+"/client", "SubmitPartialDecryption", "REQ1", partial(f, p, MspManufB))
	if r := readReveal(e, "REQ1"); r.Status != "PENDING" || r.RevealedVehicle != "" {
		t.Fatalf("con 2 contributi la richiesta deve restare PENDING: %+v", r)
	}

	e.mustFail("servono almeno 3", MspTransport+"/client", "FinalizeReveal", "REQ1")

	// Terzo validatore e finalizzazione: il veicolo viene identificato
	e.mustOK(MspTransport+"/client", "SubmitPartialDecryption", "REQ1", partial(f, p, MspTransport))
	if r := readReveal(e, "REQ1"); r.Status != "PENDING" || len(r.Partials) != 3 {
		t.Fatalf("prima della finalizzazione la richiesta resta PENDING con 3 contributi: %+v", r)
	}
	e.mustFail("ACCESSO NEGATO", "IntruderMSP/client", "FinalizeReveal", "REQ1")
	e.mustOK(MspTransport+"/client", "FinalizeReveal", "REQ1")
	r := readReveal(e, "REQ1")
	if r.Status != "REVEALED" || r.RevealedVehicle != fmt.Sprintf("V%d", f.LeafIndex) || r.RegisteredBy != MspManufA {
		t.Fatalf("reveal errato: %+v", r)
	}
	e.mustFail("no longer pending", MspManufA+"/client", "SubmitPartialDecryption", "REQ1", partial(f, p, MspManufA))
	e.mustFail("no longer pending", MspTransport+"/client", "FinalizeReveal", "REQ1")
}

func TestAccountability_PartialsDoNotTouchRequest(t *testing.T) {
	// I contributi paralleli non devono modificare il record della richiesta,
	// altrimenti le transazioni nello stesso blocco andrebbero in conflitto (MVCC).
	e, p, f := authenticatedEnv(t)
	null := p.Inputs[InputIdxNullifier]
	e.mustOK(MspRSU+"/client", "WitnessMisconduct", "REP1", null, "ev")
	e.mustOK(MspRSU+"/client2", "WitnessMisconduct", "REP1", null, "ev")
	e.mustOK(MspTransport+"/client", "RequestReveal", "REQ1", "REP1")
	before := string(e.stub.State[prefixReveal+"REQ1"])
	for _, v := range []string{MspRSU, MspManufA, MspManufB} {
		e.mustOK(v+"/client", "SubmitPartialDecryption", "REQ1", partial(f, p, v))
		if string(e.stub.State[prefixReveal+"REQ1"]) != before {
			t.Fatalf("il contributo di %s ha modificato il record della richiesta", v)
		}
	}
}

func TestAccountability_AnyThreeValidatorsWork(t *testing.T) {
	e, p, f := authenticatedEnv(t)
	null := p.Inputs[InputIdxNullifier]
	e.mustOK(MspRSU+"/client", "WitnessMisconduct", "REP1", null, "ev")
	e.mustOK(MspRSU+"/client2", "WitnessMisconduct", "REP1", null, "ev")
	e.mustOK(MspTransport+"/client", "RequestReveal", "REQ1", "REP1")
	for _, v := range []string{MspManufA, MspManufB, MspTransport} {
		e.mustOK(v+"/client", "SubmitPartialDecryption", "REQ1", partial(f, p, v))
	}
	e.mustOK(MspRSU+"/client", "FinalizeReveal", "REQ1")
	if r := readReveal(e, "REQ1"); r.RevealedVehicle != "V2" {
		t.Fatalf("reveal errato con i validatori 2,3,4: %+v", r)
	}
}

func TestAccountability_WitnessRules(t *testing.T) {
	e, p, _ := authenticatedEnv(t)
	null := p.Inputs[InputIdxNullifier]
	e.mustFail("ACCESSO NEGATO", MspManufA+"/client", "WitnessMisconduct", "REP1", null, "ev")
	e.mustFail("nessuna autenticazione", MspRSU+"/client", "WitnessMisconduct", "REP1", "0x1234", "ev")
	e.mustOK(MspRSU+"/client", "WitnessMisconduct", "REP1", null, "ev")
	e.mustFail("gia' firmato", MspRSU+"/client", "WitnessMisconduct", "REP1", null, "ev")
	e.mustFail("altra evidenza", MspRSU+"/client2", "WitnessMisconduct", "REP1", null, "altro")
	e.mustFail("ACCESSO NEGATO", MspRSU+"/client", "RequestReveal", "REQ1", "REP1")
}

func TestAccountability_ValidatorRules(t *testing.T) {
	e, p, f := authenticatedEnv(t)
	null := p.Inputs[InputIdxNullifier]
	e.mustOK(MspRSU+"/client", "WitnessMisconduct", "REP1", null, "ev")
	e.mustOK(MspRSU+"/client2", "WitnessMisconduct", "REP1", null, "ev")
	e.mustOK(MspTransport+"/client", "RequestReveal", "REQ1", "REP1")
	e.mustFail("ACCESSO NEGATO", "IntruderMSP/client", "SubmitPartialDecryption", "REQ1", partial(f, p, MspRSU))
	e.mustOK(MspRSU+"/client", "SubmitPartialDecryption", "REQ1", partial(f, p, MspRSU))
	// Un validatore corrotto non puo' contribuire due volte (nemmeno con un'altra identita')
	e.mustFail("already submitted", MspRSU+"/admin", "SubmitPartialDecryption", "REQ1", partial(f, p, MspManufA))
	e.mustFail("sottogruppo", MspManufA+"/client", "SubmitPartialDecryption", "REQ1", `["1","2"]`)
}

func TestAccountability_WrongPartialFails(t *testing.T) {
	// Un contributo errato produce una foglia inesistente: la richiesta fallisce
	// invece di accusare un veicolo innocente.
	e, p, f := authenticatedEnv(t)
	null := p.Inputs[InputIdxNullifier]
	e.mustOK(MspRSU+"/client", "WitnessMisconduct", "REP1", null, "ev")
	e.mustOK(MspRSU+"/client2", "WitnessMisconduct", "REP1", null, "ev")
	e.mustOK(MspTransport+"/client", "RequestReveal", "REQ1", "REP1")
	e.mustOK(MspRSU+"/client", "SubmitPartialDecryption", "REQ1", partial(f, p, MspRSU))
	e.mustOK(MspManufA+"/client", "SubmitPartialDecryption", "REQ1", partial(f, p, MspManufA))
	wrong, _ := json.Marshal(bjMul(big.NewInt(12345), bjG).JSON())
	e.mustOK(MspManufB+"/client", "SubmitPartialDecryption", "REQ1", string(wrong))
	e.mustOK(MspTransport+"/client", "FinalizeReveal", "REQ1")
	if r := readReveal(e, "REQ1"); r.Status != "FAILED" || r.RevealedVehicle != "" {
		t.Fatalf("con un contributo errato la richiesta deve fallire: %+v", r)
	}
}

// ---------------------------------------------------------------------------
// Punto critico 2: controllo degli accessi
// ---------------------------------------------------------------------------

func TestAccess_VerifyProofOnlyRSU(t *testing.T) {
	e, proof, p := setupAuth(t)
	for _, as := range []string{MspManufA + "/client", MspTransport + "/admin", "IntruderMSP/admin"} {
		e.mustFail("ACCESSO NEGATO", as, "VerifyProof", verifyArgs(proof, p)...)
	}
}

func TestAccess_VerificationKeyAdminAndWriteOnce(t *testing.T) {
	e := newEnv(t)
	vk := readFile(t, "testdata/vk_h4.json")
	other := readFile(t, "testdata/vk_h4_other.json")
	e.mustFail("ACCESSO NEGATO", MspRSU+"/admin", "SetVerificationKey", testHeight, vk)
	e.mustFail("admin", MspTransport+"/client", "SetVerificationKey", testHeight, vk)
	e.mustOK(MspTransport+"/admin", "SetVerificationKey", testHeight, vk)
	e.mustOK(MspTransport+"/admin", "SetVerificationKey", testHeight, vk) // stessa chiave: idempotente
	e.mustFail("non puo' essere sostituita", MspTransport+"/admin", "SetVerificationKey", testHeight, other)
}

func TestVerificationKey_SameKeyWithReorderedFields(t *testing.T) {
	// CouchDB restituisce i documenti JSON con le chiavi riordinate.
	var vk map[string]interface{}
	_ = json.Unmarshal([]byte(readFile(t, "testdata/vk_h4.json")), &vk)
	var stored VerificationKeyJSON
	_ = json.Unmarshal([]byte(readFile(t, "testdata/vk_h4.json")), &stored)
	normalized, _ := json.Marshal(stored)
	reordered, _ := json.Marshal(vk)
	if string(reordered) == string(normalized) {
		t.Fatal("il test richiede due serializzazioni diverse della stessa chiave")
	}
	if !sameVerificationKey(reordered, normalized) {
		t.Fatal("la stessa chiave con campi riordinati deve risultare uguale")
	}
	var other VerificationKeyJSON
	_ = json.Unmarshal([]byte(readFile(t, "testdata/vk_h4_other.json")), &other)
	otherJSON, _ := json.Marshal(other)
	if sameVerificationKey(otherJSON, normalized) {
		t.Fatal("chiavi diverse non devono risultare uguali")
	}
}

func TestAccess_RegistrationOnlyManufacturers(t *testing.T) {
	e := newEnv(t)
	e.initTrees(8)
	e.mustFail("ACCESSO NEGATO", MspRSU+"/admin", "RegisterVehicle", "V1", "12345")
	e.mustFail("ACCESSO NEGATO", "IntruderMSP/client", "RegisterVehicle", "V1", "12345")
	e.mustOK(MspManufA+"/client", "RegisterVehicle", "V1", "12345")
	e.mustFail("already registered", MspManufB+"/client", "RegisterVehicle", "V1", "12346")
}

func TestAccess_RevokeOnlyTransport(t *testing.T) {
	e := newEnv(t)
	e.initTrees(8)
	e.mustOK(MspManufA+"/client", "RegisterVehicle", "V1", "12345")
	e.mustFail("ACCESSO NEGATO", MspManufA+"/client", "RevokeVehicle", "V1")
	e.mustOK(MspTransport+"/client", "RevokeVehicle", "V1")
	out := e.mustOK(MspRSU+"/client", "ReadVehicle", "V1")
	if !strings.Contains(out, `"revoked":true`) {
		t.Fatalf("il veicolo dovrebbe risultare revocato: %s", out)
	}
	e.mustFail("already revoked", MspTransport+"/client", "RevokeVehicle", "V1")
}
