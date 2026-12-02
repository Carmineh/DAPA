package main

import (
	"encoding/json"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/crypto/bn256"
)

// ProofJSON maps the structure of ZoKrates proof.json
type ProofJSON struct {
	Proof struct {
		A []string   `json:"a"`
		B [][]string `json:"b"`
		C []string   `json:"c"`
	} `json:"proof"`
	Inputs []string `json:"inputs"`
}

// VerificationKeyJSON maps the structure of ZoKrates verification.key
type VerificationKeyJSON struct {
	Alpha []string   `json:"alpha"`
	Beta  [][]string `json:"beta"`
	Gamma [][]string `json:"gamma"`
	Delta [][]string `json:"delta"`
	IC    [][]string `json:"gamma_abc"`
}

// parseBigInt converts a hex string to a big.Int
func parseBigInt(s string) (*big.Int, error) {
	if len(s) > 2 && s[:2] == "0x" {
		s = s[2:]
	}
	n := new(big.Int)
	_, ok := n.SetString(s, 16)
	if !ok {
		return nil, fmt.Errorf("invalid hex string: %s", s)
	}
	return n, nil
}

// parseG1 parses a ZoKrates G1 point into bn256.G1
func parseG1(coords []string) (*bn256.G1, error) {
	if len(coords) < 2 {
		return nil, fmt.Errorf("invalid G1 coordinates")
	}
	x, err := parseBigInt(coords[0])
	if err != nil {
		return nil, err
	}
	y, err := parseBigInt(coords[1])
	if err != nil {
		return nil, err
	}

	var buf [64]byte
	x.FillBytes(buf[0:32])
	y.FillBytes(buf[32:64])

	g1 := new(bn256.G1)
	_, err = g1.Unmarshal(buf[:])
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal G1: %v", err)
	}
	return g1, nil
}

// parseG2 parses a ZoKrates G2 point into bn256.G2
// ZoKrates outputs G2 as [[X_imag, X_real], [Y_imag, Y_real]]
func parseG2(coords [][]string) (*bn256.G2, error) {
	if len(coords) < 2 || len(coords[0]) < 2 || len(coords[1]) < 2 {
		return nil, fmt.Errorf("invalid G2 coordinates")
	}
	xImag, err := parseBigInt(coords[0][0])
	if err != nil {
		return nil, err
	}
	xReal, err := parseBigInt(coords[0][1])
	if err != nil {
		return nil, err
	}
	yImag, err := parseBigInt(coords[1][0])
	if err != nil {
		return nil, err
	}
	yReal, err := parseBigInt(coords[1][1])
	if err != nil {
		return nil, err
	}

	var buf [128]byte
	xReal.FillBytes(buf[0:32])
	xImag.FillBytes(buf[32:64])
	yReal.FillBytes(buf[64:96])
	yImag.FillBytes(buf[96:128])

	g2 := new(bn256.G2)
	_, err = g2.Unmarshal(buf[:])
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal G2: %v", err)
	}
	return g2, nil
}

// VerifyGroth16 takes the proof and verification key JSON strings and validates them using bn256 pairing.
func VerifyGroth16(proofStr, vkStr string) (bool, error) {
	var proofJSON ProofJSON
	if err := json.Unmarshal([]byte(proofStr), &proofJSON); err != nil {
		return false, fmt.Errorf("failed to unmarshal proof: %v", err)
	}

	var vkJSON VerificationKeyJSON
	if err := json.Unmarshal([]byte(vkStr), &vkJSON); err != nil {
		return false, fmt.Errorf("failed to unmarshal verification key: %v", err)
	}

	// Parse Proof Points
	pA, err := parseG1(proofJSON.Proof.A)
	if err != nil {
		return false, err
	}
	pB, err := parseG2(proofJSON.Proof.B)
	if err != nil {
		return false, err
	}
	pC, err := parseG1(proofJSON.Proof.C)
	if err != nil {
		return false, err
	}

	// Parse Verification Key Points
	vkAlpha, err := parseG1(vkJSON.Alpha)
	if err != nil {
		return false, err
	}
	vkBeta, err := parseG2(vkJSON.Beta)
	if err != nil {
		return false, err
	}
	vkGamma, err := parseG2(vkJSON.Gamma)
	if err != nil {
		return false, err
	}
	vkDelta, err := parseG2(vkJSON.Delta)
	if err != nil {
		return false, err
	}

	// Ensure inputs match IC length
	if len(proofJSON.Inputs)+1 != len(vkJSON.IC) {
		return false, fmt.Errorf("number of inputs does not match verification key IC length")
	}

	// Calculate Linear Combination for Public Inputs: IC_0 + sum(input_i * IC_{i+1})
	vkX, err := parseG1(vkJSON.IC[0])
	if err != nil {
		return false, err
	}

	for i := 0; i < len(proofJSON.Inputs); i++ {
		inputBig, err := parseBigInt(proofJSON.Inputs[i])
		if err != nil {
			return false, err
		}

		ic_i, err := parseG1(vkJSON.IC[i+1])
		if err != nil {
			return false, err
		}

		// Scalar multiplication
		scaled := new(bn256.G1).ScalarMult(ic_i, inputBig)
		vkX.Add(vkX, scaled)
	}

	// Negate points for pairing check: e(A, B) * e(-Alpha, Beta) * e(-X, Gamma) * e(-C, Delta) == 1
	negAlpha := new(bn256.G1).Neg(vkAlpha)
	negX := new(bn256.G1).Neg(vkX)
	negC := new(bn256.G1).Neg(pC)

	// Perform Pairing Check using the core equation for Groth16
	g1Array := []*bn256.G1{pA, negAlpha, negX, negC}
	g2Array := []*bn256.G2{pB, vkBeta, vkGamma, vkDelta}

	isValid := bn256.PairingCheck(g1Array, g2Array)
	return isValid, nil
}
