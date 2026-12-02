package main

import (
	"math/big"
)

// Implementazione di Poseidon (t = 3, alpha = 5, 8 round completi + 57 parziali)
// equivalente a "hashes/poseidon/poseidon" di ZoKrates con 2 input.
// Serve al chaincode per ricalcolare l'albero Merkle dei veicoli registrati:
// ogni peer esegue lo stesso calcolo, quindi la radice e' garantita dal
// consenso e non da una singola organizzazione.

var (
	poseidonC []*big.Int
	poseidonM [poseidonT][poseidonT]*big.Int
)

func init() {
	poseidonC = make([]*big.Int, len(poseidonCStr))
	for i, s := range poseidonCStr {
		poseidonC[i] = mustBig(s)
	}
	for i := 0; i < poseidonT; i++ {
		for j := 0; j < poseidonT; j++ {
			poseidonM[i][j] = mustBig(poseidonMStr[i][j])
		}
	}
	if len(poseidonC) != poseidonT*(poseidonFullRounds+poseidonPartialRounds) {
		panic("poseidon: numero di costanti non valido")
	}
}

func mustBig(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("poseidon: costante non valida " + s)
	}
	return n
}

func pow5(x *big.Int) *big.Int {
	x2 := new(big.Int).Mul(x, x)
	x2.Mod(x2, bn254FieldModulus)
	x4 := new(big.Int).Mul(x2, x2)
	x4.Mod(x4, bn254FieldModulus)
	x5 := x4.Mul(x4, x)
	return x5.Mod(x5, bn254FieldModulus)
}

// Poseidon2 calcola Poseidon([a, b]). Gli input devono essere elementi di campo (< r).
func Poseidon2(a, b *big.Int) *big.Int {
	state := [poseidonT]*big.Int{big.NewInt(0), new(big.Int).Set(a), new(big.Int).Set(b)}
	rounds := poseidonFullRounds + poseidonPartialRounds
	half := poseidonFullRounds / 2

	for r := 0; r < rounds; r++ {
		// ARK: aggiunta delle costanti di round
		for i := 0; i < poseidonT; i++ {
			state[i].Add(state[i], poseidonC[r*poseidonT+i])
			state[i].Mod(state[i], bn254FieldModulus)
		}
		// S-box: completa nei round esterni, solo sul primo elemento nei round parziali
		state[0] = pow5(state[0])
		if r < half || r >= half+poseidonPartialRounds {
			for i := 1; i < poseidonT; i++ {
				state[i] = pow5(state[i])
			}
		}
		// MIX: moltiplicazione per la matrice MDS
		var next [poseidonT]*big.Int
		for i := 0; i < poseidonT; i++ {
			acc := new(big.Int)
			for j := 0; j < poseidonT; j++ {
				acc.Add(acc, new(big.Int).Mul(poseidonM[i][j], state[j]))
			}
			next[i] = acc.Mod(acc, bn254FieldModulus)
		}
		state = next
	}
	return state[0]
}
