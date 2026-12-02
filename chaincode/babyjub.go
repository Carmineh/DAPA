package main

import (
	"encoding/json"
	"fmt"
	"math/big"
)

// Curva BabyJubJub (twisted Edwards su BN254) con i parametri di
// "ecc/babyjubjubParams" di ZoKrates. Serve al chaincode per la chiave di
// soglia del consorzio (DKG) e per combinare le decifrature parziali.

var (
	bjA     = big.NewInt(168700)
	bjD     = big.NewInt(168696)
	bjOrder = mustBig("2736030358979909402780800718157159386076813972158567259200215660948447373041")
	bjG     = Point{
		X: mustBig("16540640123574156134436876038791482806971768689494387082833631921987005038935"),
		Y: mustBig("20819045374670962167435360035096875258406992893633759881276124905556507972311"),
	}
)

// Point e' un punto della curva in coordinate affini (u, v).
type Point struct {
	X *big.Int
	Y *big.Int
}

func bjInfinity() Point { return Point{big.NewInt(0), big.NewInt(1)} }

func modP(x *big.Int) *big.Int { return x.Mod(x, bn254FieldModulus) }

func bjAdd(p1, p2 Point) Point {
	u1u2 := modP(new(big.Int).Mul(p1.X, p2.X))
	v1v2 := modP(new(big.Int).Mul(p1.Y, p2.Y))
	t := modP(new(big.Int).Mul(bjD, new(big.Int).Mul(u1u2, v1v2)))

	num1 := modP(new(big.Int).Add(new(big.Int).Mul(p1.X, p2.Y), new(big.Int).Mul(p1.Y, p2.X)))
	den1 := modP(new(big.Int).Add(big.NewInt(1), t))
	num2 := modP(new(big.Int).Sub(v1v2, new(big.Int).Mul(bjA, u1u2)))
	den2 := modP(new(big.Int).Sub(big.NewInt(1), t))

	x := modP(new(big.Int).Mul(num1, new(big.Int).ModInverse(den1, bn254FieldModulus)))
	y := modP(new(big.Int).Mul(num2, new(big.Int).ModInverse(den2, bn254FieldModulus)))
	return Point{x, y}
}

func bjMul(k *big.Int, p Point) Point {
	acc := bjInfinity()
	cur := p
	e := new(big.Int).Set(k)
	for e.Sign() > 0 {
		if e.Bit(0) == 1 {
			acc = bjAdd(acc, cur)
		}
		cur = bjAdd(cur, cur)
		e.Rsh(e, 1)
	}
	return acc
}

func (p Point) Equal(q Point) bool { return p.X.Cmp(q.X) == 0 && p.Y.Cmp(q.Y) == 0 }

func (p Point) IsInfinity() bool { return p.Equal(bjInfinity()) }

func bjOnCurve(p Point) bool {
	uu := modP(new(big.Int).Mul(p.X, p.X))
	vv := modP(new(big.Int).Mul(p.Y, p.Y))
	left := modP(new(big.Int).Add(new(big.Int).Mul(bjA, uu), vv))
	right := modP(new(big.Int).Add(big.NewInt(1), new(big.Int).Mul(bjD, new(big.Int).Mul(uu, vv))))
	return left.Cmp(right) == 0
}

// bjInSubgroup controlla che il punto stia sulla curva e nel sottogruppo primo di G.
func bjInSubgroup(p Point) bool {
	return bjOnCurve(p) && bjMul(bjOrder, p).IsInfinity()
}

// PointJSON e' la rappresentazione [x, y] in decimale usata sul ledger e dai client.
type PointJSON [2]string

func (p Point) JSON() PointJSON { return PointJSON{p.X.String(), p.Y.String()} }

func parsePoint(pj PointJSON) (Point, error) {
	var p Point
	for i, s := range pj {
		c, err := canonicalField(s)
		if err != nil {
			return p, fmt.Errorf("coordinata %d non valida: %v", i, err)
		}
		if i == 0 {
			p.X = mustBig(c)
		} else {
			p.Y = mustBig(c)
		}
	}
	return p, nil
}

func parsePointString(s string) (Point, error) {
	var pj PointJSON
	if err := json.Unmarshal([]byte(s), &pj); err != nil {
		return Point{}, fmt.Errorf("punto non valido (atteso [\"x\",\"y\"]): %v", err)
	}
	return parsePoint(pj)
}
