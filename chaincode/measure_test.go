package main

// Misure per la valutazione (punto 4). Il test e' saltato nei normali
// `go test`: si attiva con DAPA_MEASURE=1 e scrive i campioni grezzi in
// formato JSON nel file indicato da DAPA_MEASURE_OUT.
//
//   DAPA_MEASURE=1 DAPA_MEASURE_N=1000 DAPA_MEASURE_OUT=../results/go_measures.json \
//     go test -run TestMeasure -count=1 .
//
// Contenuto:
//   - verifica Groth16 pura (la stessa funzione eseguita dal chaincode);
//   - combinazione del reveal (Lagrange + 3 moltiplicazioni su curva + Poseidon);
//   - Poseidon a 2 input;
//   - baseline con Trusted Authority: firma e verifica ECDSA P-256 di
//     pseudonimi e messaggi, controllo della lista di revoca, reveal come
//     lookup nel database della TA;
//   - byte scritti nel World State da ogni operazione (registrazione,
//     autenticazione, report, reveal), misurati confrontando lo stato del
//     MockStub prima e dopo.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"
)

type measureOutput struct {
	Env     map[string]string    `json:"env"`
	Samples map[string][]float64 `json:"samples_ms"`
	Storage map[string]int       `json:"storage_bytes"`
	Notes   map[string]string    `json:"notes"`
}

func timeIt(n int, f func()) []float64 {
	out := make([]float64, n)
	for i := 0; i < n; i++ {
		t0 := time.Now()
		f()
		out[i] = float64(time.Since(t0).Nanoseconds()) / 1e6
	}
	return out
}

// stateSize: byte (chiave + valore) delle voci nuove o modificate tra due istantanee.
func stateDelta(before, after map[string][]byte) int {
	total := 0
	for k, v := range after {
		if old, ok := before[k]; !ok || string(old) != string(v) {
			total += len(k) + len(v)
		}
	}
	return total
}

func snapshot(e *env) map[string][]byte {
	s := make(map[string][]byte, len(e.stub.State))
	for k, v := range e.stub.State {
		s[k] = append([]byte(nil), v...)
	}
	return s
}

func TestMeasure(t *testing.T) {
	if os.Getenv("DAPA_MEASURE") != "1" {
		t.Skip("misure disattivate (DAPA_MEASURE=1 per eseguirle)")
	}
	n := 1000
	if v, err := strconv.Atoi(os.Getenv("DAPA_MEASURE_N")); err == nil && v > 0 {
		n = v
	}
	out := measureOutput{
		Env: map[string]string{
			"go":         runtime.Version(),
			"goos":       runtime.GOOS,
			"goarch":     runtime.GOARCH,
			"cpus":       fmt.Sprint(runtime.NumCPU()),
			"iterations": fmt.Sprint(n),
		},
		Samples: map[string][]float64{},
		Storage: map[string]int{},
		Notes: map[string]string{
			"verify_groth16": "Il costo della verifica Groth16 dipende dal numero di input pubblici (8), non dall'altezza dell'albero: la prova di fixture (altezza 4) e' rappresentativa di tutte le altezze.",
		},
	}

	// --- DAPA: verifica crittografica pura ------------------------------------
	proof := readFile(t, "testdata/proof_h4.json")
	vk := readFile(t, "testdata/vk_h4.json")
	if ok, err := VerifyGroth16(proof, vk); err != nil || !ok {
		t.Fatalf("prova di fixture non valida: %v", err)
	}
	out.Samples["dapa_verify_groth16"] = timeIt(n, func() { _, _ = VerifyGroth16(proof, vk) })

	a, b := big.NewInt(123456789), big.NewInt(987654321)
	out.Samples["poseidon2"] = timeIt(n, func() { Poseidon2(a, b) })

	// --- DAPA: combinazione del reveal (solo calcolo, senza ledger) ------------
	f := loadAcc(t)
	var p ProofJSON
	_ = json.Unmarshal([]byte(proof), &p)
	c1x, _ := canonicalField(p.Inputs[InputIdxC1X])
	c1y, _ := canonicalField(p.Inputs[InputIdxC1Y])
	c1 := Point{mustBig(c1x), mustBig(c1y)}
	partials := map[string]PointJSON{}
	for _, v := range []string{MspRSU, MspManufA, MspManufB} {
		share := mustBig(f.Shares[fmt.Sprint(ValidatorShareIndex[v])])
		partials[v] = bjMul(share, c1).JSON()
	}
	c2, _ := canonicalField(p.Inputs[InputIdxC2])
	out.Samples["dapa_reveal_combine"] = timeIt(n, func() {
		k := bjInfinity()
		for v, d := range partials {
			xi := big.NewInt(int64(ValidatorShareIndex[v]))
			num, den := big.NewInt(1), big.NewInt(1)
			for w := range partials {
				if w == v {
					continue
				}
				xj := big.NewInt(int64(ValidatorShareIndex[w]))
				num.Mul(num, new(big.Int).Neg(xj)).Mod(num, bjOrder)
				den.Mul(den, new(big.Int).Sub(xi, xj)).Mod(den, bjOrder)
			}
			lambda := num.Mul(num, new(big.Int).ModInverse(den, bjOrder))
			pt, _ := parsePoint(d)
			k = bjAdd(k, bjMul(lambda.Mod(lambda, bjOrder), pt))
		}
		modP(new(big.Int).Sub(mustBig(c2), Poseidon2(k.X, k.Y)))
	})
	// Lavoro di un singolo validatore: D_j = s_j * C1
	share := mustBig(f.Shares["1"])
	out.Samples["dapa_partial_decrypt"] = timeIt(n, func() { bjMul(share, c1) })

	// --- Baseline con Trusted Authority (ECDSA P-256) -------------------------
	taKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pseudoKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pseudoPub := elliptic.Marshal(elliptic.P256(), pseudoKey.X, pseudoKey.Y)
	certDigest := sha256.Sum256(pseudoPub)
	msg := []byte(f.Message + "|" + fmt.Sprint(f.Timestamp))
	msgDigest := sha256.Sum256(msg)

	// TA: emissione di un certificato di pseudonimo (firma sulla chiave pubblica)
	out.Samples["baseline_ta_issue_pseudonym"] = timeIt(n, func() {
		_, _, _ = ecdsa.Sign(rand.Reader, taKey, certDigest[:])
	})
	certR, certS, _ := ecdsa.Sign(rand.Reader, taKey, certDigest[:])
	// Veicolo: firma del messaggio con la chiave di pseudonimo
	out.Samples["baseline_vehicle_sign"] = timeIt(n, func() {
		d := sha256.Sum256(msg)
		_, _, _ = ecdsa.Sign(rand.Reader, pseudoKey, d[:])
	})
	msgR, msgS, _ := ecdsa.Sign(rand.Reader, pseudoKey, msgDigest[:])
	// RSU: verifica del certificato della TA, della firma del messaggio e della CRL
	crl := map[string]bool{}
	for i := 0; i < 1000; i++ {
		crl[fmt.Sprintf("revocato-%d", i)] = true
	}
	pseudoID := fmt.Sprintf("%x", certDigest)
	out.Samples["baseline_rsu_verify"] = timeIt(n, func() {
		cd := sha256.Sum256(pseudoPub)
		okCert := ecdsa.Verify(&taKey.PublicKey, cd[:], certR, certS)
		md := sha256.Sum256(msg)
		okMsg := ecdsa.Verify(&pseudoKey.PublicKey, md[:], msgR, msgS)
		if !okCert || !okMsg || crl[pseudoID] {
			t.Fatal("verifica baseline fallita")
		}
	})
	// TA: reveal = lookup pseudonimo -> identita' nel database centrale
	db := map[string]string{}
	for i := 0; i < 100000; i++ {
		db[fmt.Sprintf("pseudo-%d", i)] = fmt.Sprintf("VIN-%d", i)
	}
	db[pseudoID] = "ZAR15900001234567"
	out.Samples["baseline_ta_reveal_lookup"] = timeIt(n, func() { _ = db[pseudoID] })

	// --- Storage nel World State -------------------------------------------------
	// Registrazione con i tre alberi del prototipo (8, 16, 24) e con uno solo (16).
	for _, cfg := range []struct {
		name    string
		heights []int
	}{{"register_vehicle_3_trees_8_16_24", []int{8, 16, 24}}, {"register_vehicle_1_tree_16", []int{16}}} {
		e := newEnv(t)
		e.initTrees(cfg.heights...)
		e.register("WARMUP", randomLeaf()) // la prima registrazione crea anche contatori e metadati
		before := snapshot(e)
		e.register("VEICOLO_MISURATO", randomLeaf())
		out.Storage[cfg.name] = stateDelta(before, snapshot(e))
	}
	{
		e := newEnv(t)
		e.initTrees(16)
		e.register("V", randomLeaf())
		before := snapshot(e)
		e.mustOK(MspManufA+"/client", "RegisterVehicle", "V_RECORD_ONLY", randomLeaf())
		after := snapshot(e)
		rec := 0
		for k, v := range after {
			if _, ok := before[k]; !ok && (k == prefixVehicle+"V_RECORD_ONLY") {
				rec += len(k) + len(v)
			}
		}
		out.Storage["vehicle_record_only"] = rec
	}
	{
		e, prf, pp := setupAuth(t)
		before := snapshot(e)
		e.mustOK(MspRSU+"/client", "VerifyProof", verifyArgs(prf, pp)...)
		out.Storage["authentication_record"] = stateDelta(before, snapshot(e))

		null := pp.Inputs[InputIdxNullifier]
		before = snapshot(e)
		e.mustOK(MspRSU+"/client", "WitnessMisconduct", "REP1", null, "falso allarme")
		e.mustOK(MspRSU+"/client2", "WitnessMisconduct", "REP1", null, "falso allarme")
		e.mustOK(MspTransport+"/client", "RequestReveal", "REQ1", "REP1")
		for _, v := range []string{MspRSU, MspManufA, MspManufB} {
			e.mustOK(v+"/client", "SubmitPartialDecryption", "REQ1", partial(f, pp, v))
		}
		e.mustOK(MspTransport+"/client", "FinalizeReveal", "REQ1")
		out.Storage["misconduct_and_reveal"] = stateDelta(before, snapshot(e))
		var raw map[string]interface{}
		_ = json.Unmarshal([]byte(proof), &raw)
		compact, _ := json.Marshal(raw)
		out.Storage["proof_json_compact"] = len(compact)
	}
	out.Storage["groth16_proof_binary"] = 2*32 + 4*32 + 2*32 // A (G1) + B (G2) + C (G1), coordinate da 32 byte

	path := os.Getenv("DAPA_MEASURE_OUT")
	if path == "" {
		path = "go_measures.json"
	}
	b2, _ := json.MarshalIndent(out, "", " ")
	if err := os.WriteFile(path, b2, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("misure scritte in %s", path)
}
