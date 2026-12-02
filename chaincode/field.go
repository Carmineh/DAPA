package main

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"strings"
)

// bn254FieldModulus e' l'ordine r del campo scalare di BN254 (la curva usata
// da ZoKrates "bn128"). Tutti gli input pubblici di Groth16 vivono in questo campo.
var bn254FieldModulus, _ = new(big.Int).SetString(
	"21888242871839275222246405745257275088548364400416034343698204186575808495617", 10)

// canonicalField interpreta un elemento di campo scritto in esadecimale ("0x...")
// o in decimale e lo restituisce nella forma canonica decimale.
//
// Il controllo value < r e' essenziale: il verificatore Groth16 riduce gli input
// modulo r, quindi x e x+r superano entrambi la verifica. Senza questo controllo
// un attaccante potrebbe riusare la stessa prova con un nullifier "diverso"
// (x+r) aggirando la protezione anti-replay.
func canonicalField(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("elemento di campo vuoto")
	}
	n := new(big.Int)
	var ok bool
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		_, ok = n.SetString(s[2:], 16)
	} else {
		_, ok = n.SetString(s, 10)
	}
	if !ok {
		return "", fmt.Errorf("elemento di campo non valido: %s", s)
	}
	if n.Sign() < 0 || n.Cmp(bn254FieldModulus) >= 0 {
		return "", fmt.Errorf("elemento di campo fuori dal range [0, r): %s", s)
	}
	return n.String(), nil
}

// Indici degli input pubblici prodotti dal circuito merkle_verifier.zok
// (prima gli input pubblici, poi gli output):
// inputs = [id_evento, pk.x, pk.y, nullifier, radice, c1.x, c1.y, c2]
const (
	InputIdxEvento    = 0
	InputIdxPkX       = 1
	InputIdxPkY       = 2
	InputIdxNullifier = 3
	InputIdxRoot      = 4
	InputIdxC1X       = 5
	InputIdxC1Y       = 6
	InputIdxC2        = 7
	NumPublicInputs   = 8
)

// PublicInputs contiene gli input pubblici della prova in forma canonica.
type PublicInputs struct {
	IDEvento   string
	Nullifier  string
	MerkleRoot string
	PK         Point  // chiave di soglia usata dal veicolo per cifrare
	C1         Point  // cifratura ElGamal della foglia: C1 = r*G
	C2         string //                                C2 = foglia + Poseidon(r*PK)
}

// bindPublicInputs (punto critico 1) controlla che i valori dichiarati negli
// argomenti della transazione coincidano con gli input pubblici effettivamente
// verificati dalla prova. Senza questo legame un attaccante puo' generare una
// prova valida su un albero inventato da lui e dichiarare come argomento una
// radice registrata da altri.
func bindPublicInputs(proof *ProofJSON, idEvento, nullifier, merkleRoot string) (*PublicInputs, error) {
	if len(proof.Inputs) != NumPublicInputs {
		return nil, fmt.Errorf("la prova contiene %d input pubblici, attesi %d", len(proof.Inputs), NumPublicInputs)
	}

	canon := make([]string, NumPublicInputs)
	for i, in := range proof.Inputs {
		c, err := canonicalField(in)
		if err != nil {
			return nil, fmt.Errorf("input pubblico %d della prova: %v", i, err)
		}
		canon[i] = c
	}

	declared := []struct {
		name  string
		value string
		idx   int
	}{
		{"messaggio/timestamp (id_evento)", idEvento, InputIdxEvento},
		{"nullifier", nullifier, InputIdxNullifier},
		{"merkleRoot", merkleRoot, InputIdxRoot},
	}
	for _, d := range declared {
		c, err := canonicalField(d.value)
		if err != nil {
			return nil, fmt.Errorf("argomento %s: %v", d.name, err)
		}
		if c != canon[d.idx] {
			return nil, fmt.Errorf("ACCESSO NEGATO: l'argomento %s non corrisponde all'input pubblico della prova", d.name)
		}
	}

	return &PublicInputs{
		IDEvento:   canon[InputIdxEvento],
		Nullifier:  canon[InputIdxNullifier],
		MerkleRoot: canon[InputIdxRoot],
		PK:         Point{mustBig(canon[InputIdxPkX]), mustBig(canon[InputIdxPkY])},
		C1:         Point{mustBig(canon[InputIdxC1X]), mustBig(canon[InputIdxC1Y])},
		C2:         canon[InputIdxC2],
	}, nil
}

// MessageHash riduce un messaggio arbitrario a un elemento di campo:
// SHA-256 del messaggio, troncato a 248 bit (sempre minore di r).
func MessageHash(message string) *big.Int {
	h := sha256.Sum256([]byte(message))
	n := new(big.Int).SetBytes(h[:])
	return n.Rsh(n, 8)
}

// EventID lega una prova a un messaggio e al suo timestamp:
// id_evento = Poseidon(H(messaggio), timestamp).
// Il nullifier Poseidon(sk, id_evento) e' quindi diverso per ogni messaggio
// (nessun collegamento tra messaggi dello stesso veicolo) e ripetere lo
// stesso messaggio con lo stesso timestamp e' un replay.
func EventID(message string, timestamp int64) *big.Int {
	return Poseidon2(MessageHash(message), big.NewInt(timestamp))
}
