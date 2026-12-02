package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"sort"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

// ============================================================================
// Albero Merkle on-chain dei veicoli registrati (punto 2)
// ----------------------------------------------------------------------------
// - Foglia di un veicolo:   Poseidon(sk, 0)  (= pkCommitment inviato in registrazione)
// - Nodo interno:           Poseidon(sinistro, destro)
// - Sottoalbero vuoto:      0 a qualunque livello ("dummy_value" in config.json)
// - Foglia revocata:        0
//
// L'albero e' aggiornato dal chaincode a ogni registrazione e revoca: ogni
// peer che fa endorsement ripete lo stesso calcolo deterministico, quindi la
// radice e' garantita dal consenso e nessuna organizzazione puo' pubblicare
// una radice arbitraria. Possono coesistere alberi di altezze diverse
// (8, 16, 24) per il benchmark: ogni registrazione inserisce la foglia in tutti.
//
// Un sottoalbero vuoto vale 0 invece di Poseidon(0, 0): e' sicuro perche'
// nessuno conosce una controimmagine di 0 e la foglia e' sempre Poseidon(sk, 0),
// e rende gli alberi coerenti con il circuito e con i percorsi a zero.
// ============================================================================

const (
	prefixTree    = "tree_"
	keyTreeIndex  = "trees_index"
	keyVehicleCnt = "vehicle_count"
	maxTreeHeight = 32
)

// TreeMeta descrive lo stato corrente di un albero.
type TreeMeta struct {
	ObjectType    string `json:"docType"`
	Height        int    `json:"height"`
	NextIndex     int64  `json:"nextIndex"`
	Root          string `json:"root"`
	RevocationSeq int64  `json:"revocationSeq"`
	UpdatedAt     int64  `json:"updatedAt"`
}

// MerkleRootRecord rappresenta una radice valida dello storico.
type MerkleRootRecord struct {
	ObjectType    string `json:"docType"`
	Height        int    `json:"height"`
	Root          string `json:"root"`
	Timestamp     int64  `json:"timestamp"`
	LeafCount     int64  `json:"leafCount"`
	RevocationSeq int64  `json:"revocationSeq"`
}

// MerkleProof e' il percorso di inclusione di una foglia, nel formato atteso
// dal circuito: selettori[i] = true se il nodo corrente e' figlio destro.
type MerkleProof struct {
	Height    int      `json:"height"`
	LeafIndex int64    `json:"leafIndex"`
	Leaf      string   `json:"leaf"`
	Root      string   `json:"root"`
	Siblings  []string `json:"siblings"`
	PathBits  []bool   `json:"pathBits"`
}

func treeMetaKey(h int) string { return fmt.Sprintf("%s%d_meta", prefixTree, h) }
func treeNodeKey(h, lvl int, i int64) string {
	return fmt.Sprintf("%s%d_n_%d_%d", prefixTree, h, lvl, i)
}
func rootKey(h int, root string) string { return fmt.Sprintf("%s%d_%s", prefixRoot, h, root) }

// treeSession tiene in memoria nodi e metadati modificati durante la transazione:
// in Fabric GetState non vede le scritture della transazione in corso, quindi
// inserimenti multipli (batch) devono leggere dalla cache.
type treeSession struct {
	ctx     contractapi.TransactionContextInterface
	heights []int
	metas   map[int]*TreeMeta
	nodes   map[string]*big.Int
	touched map[int]bool
}

func loadTreeHeights(ctx contractapi.TransactionContextInterface) ([]int, error) {
	b, err := ctx.GetStub().GetState(keyTreeIndex)
	if err != nil {
		return nil, fmt.Errorf("failed to read tree index: %v", err)
	}
	var heights []int
	if b != nil {
		if err := json.Unmarshal(b, &heights); err != nil {
			return nil, err
		}
	}
	return heights, nil
}

func newTreeSession(ctx contractapi.TransactionContextInterface) (*treeSession, error) {
	heights, err := loadTreeHeights(ctx)
	if err != nil {
		return nil, err
	}
	if len(heights) == 0 {
		return nil, fmt.Errorf("nessun albero Merkle inizializzato: eseguire InitMerkleTree prima di registrare veicoli")
	}
	s := &treeSession{ctx: ctx, heights: heights, metas: map[int]*TreeMeta{},
		nodes: map[string]*big.Int{}, touched: map[int]bool{}}
	for _, h := range heights {
		m, err := readTreeMeta(ctx, h)
		if err != nil {
			return nil, err
		}
		s.metas[h] = m
	}
	return s, nil
}

func readTreeMeta(ctx contractapi.TransactionContextInterface, h int) (*TreeMeta, error) {
	b, err := ctx.GetStub().GetState(treeMetaKey(h))
	if err != nil {
		return nil, fmt.Errorf("failed to read tree meta: %v", err)
	}
	if b == nil {
		return nil, fmt.Errorf("albero Merkle di altezza %d non inizializzato", h)
	}
	var m TreeMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func readNode(ctx contractapi.TransactionContextInterface, cache map[string]*big.Int, h, lvl int, i int64) (*big.Int, error) {
	key := treeNodeKey(h, lvl, i)
	if cache != nil {
		if v, ok := cache[key]; ok {
			return v, nil
		}
	}
	b, err := ctx.GetStub().GetState(key)
	if err != nil {
		return nil, fmt.Errorf("failed to read tree node: %v", err)
	}
	if b == nil {
		return big.NewInt(0), nil
	}
	return mustBig(string(b)), nil
}

// setLeaf scrive una foglia e ricalcola il percorso fino alla radice.
func (s *treeSession) setLeaf(h int, index int64, leaf *big.Int) error {
	cur := leaf
	s.nodes[treeNodeKey(h, 0, index)] = cur
	idx := index
	for lvl := 0; lvl < h; lvl++ {
		sib, err := readNode(s.ctx, s.nodes, h, lvl, idx^1)
		if err != nil {
			return err
		}
		if idx&1 == 1 {
			cur = Poseidon2(sib, cur)
		} else {
			cur = Poseidon2(cur, sib)
		}
		idx >>= 1
		s.nodes[treeNodeKey(h, lvl+1, idx)] = cur
	}
	s.metas[h].Root = cur.String()
	s.touched[h] = true
	return nil
}

// insert aggiunge una foglia in tutti gli alberi e ne restituisce l'indice.
func (s *treeSession) insert(leaf *big.Int) (int64, error) {
	var index int64 = -1
	for _, h := range s.heights {
		m := s.metas[h]
		if index == -1 {
			index = m.NextIndex
		} else if m.NextIndex != index {
			return 0, fmt.Errorf("alberi Merkle non allineati (altezza %d)", h)
		}
		if index >= int64(1)<<uint(h) {
			return 0, fmt.Errorf("albero Merkle di altezza %d pieno (%d foglie)", h, index)
		}
		if err := s.setLeaf(h, index, leaf); err != nil {
			return 0, err
		}
		m.NextIndex = index + 1
	}
	return index, nil
}

// revoke azzera la foglia in tutti gli alberi e invalida le radici precedenti.
func (s *treeSession) revoke(index int64) error {
	for _, h := range s.heights {
		if err := s.setLeaf(h, index, big.NewInt(0)); err != nil {
			return err
		}
		s.metas[h].RevocationSeq++
	}
	return nil
}

// flush salva nodi, metadati e la nuova radice di ogni albero modificato.
func (s *treeSession) flush() error {
	now, err := txTime(s.ctx)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(s.nodes))
	for k := range s.nodes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := s.ctx.GetStub().PutState(k, []byte(s.nodes[k].String())); err != nil {
			return err
		}
	}
	for _, h := range s.heights {
		if !s.touched[h] {
			continue
		}
		m := s.metas[h]
		m.UpdatedAt = now
		if _, err := putJSON(s.ctx, treeMetaKey(h), m); err != nil {
			return err
		}
		rec := MerkleRootRecord{ObjectType: "merkle_root", Height: h, Root: m.Root,
			Timestamp: now, LeafCount: m.NextIndex, RevocationSeq: m.RevocationSeq}
		recJSON, err := putJSON(s.ctx, rootKey(h, m.Root), rec)
		if err != nil {
			return err
		}
		if err := s.ctx.GetStub().SetEvent("MerkleRootUpdated", recJSON); err != nil {
			return err
		}
	}
	return nil
}

// ============================================================================
// Funzioni del contratto
// ============================================================================

// InitMerkleTree crea l'albero di una data altezza. Va eseguita prima della
// prima registrazione, cosi' tutti gli alberi hanno gli stessi indici di foglia.
// Autorizzati: admin di RoleSetupAdmin. Idempotente.
func (s *SmartContract) InitMerkleTree(ctx contractapi.TransactionContextInterface, height int) error {
	if _, err := requireRole(ctx, RoleSetupAdmin, "InitMerkleTree"); err != nil {
		return err
	}
	if err := requireAdmin(ctx, "InitMerkleTree"); err != nil {
		return err
	}
	if height <= 0 || height > maxTreeHeight {
		return fmt.Errorf("altezza dell'albero non valida: %d", height)
	}
	heights, err := loadTreeHeights(ctx)
	if err != nil {
		return err
	}
	for _, h := range heights {
		if h == height {
			return nil
		}
	}
	cnt, err := ctx.GetStub().GetState(keyVehicleCnt)
	if err != nil {
		return err
	}
	if cnt != nil && string(cnt) != "0" {
		return fmt.Errorf("impossibile creare un nuovo albero: ci sono gia' veicoli registrati")
	}
	now, err := txTime(ctx)
	if err != nil {
		return err
	}
	if _, err := putJSON(ctx, treeMetaKey(height), TreeMeta{ObjectType: "merkle_tree", Height: height,
		Root: "0", UpdatedAt: now}); err != nil {
		return err
	}
	heights = append(heights, height)
	sort.Ints(heights)
	_, err = putJSON(ctx, keyTreeIndex, heights)
	return err
}

// GetTreeInfo restituisce lo stato corrente dell'albero di una data altezza.
func (s *SmartContract) GetTreeInfo(ctx contractapi.TransactionContextInterface, height int) (*TreeMeta, error) {
	return readTreeMeta(ctx, height)
}

// GetMerkleProof restituisce il percorso di inclusione della foglia `leafIndex`
// rispetto alla radice corrente, nel formato degli input privati del circuito.
func (s *SmartContract) GetMerkleProof(ctx contractapi.TransactionContextInterface, height int, leafIndex int64) (*MerkleProof, error) {
	meta, err := readTreeMeta(ctx, height)
	if err != nil {
		return nil, err
	}
	if leafIndex < 0 || leafIndex >= meta.NextIndex {
		return nil, fmt.Errorf("foglia %d inesistente (foglie: %d)", leafIndex, meta.NextIndex)
	}
	leaf, err := readNode(ctx, nil, height, 0, leafIndex)
	if err != nil {
		return nil, err
	}
	p := &MerkleProof{Height: height, LeafIndex: leafIndex, Leaf: leaf.String(), Root: meta.Root,
		Siblings: make([]string, height), PathBits: make([]bool, height)}
	idx := leafIndex
	for lvl := 0; lvl < height; lvl++ {
		sib, err := readNode(ctx, nil, height, lvl, idx^1)
		if err != nil {
			return nil, err
		}
		p.Siblings[lvl] = sib.String()
		p.PathBits[lvl] = idx&1 == 1
		idx >>= 1
	}
	return p, nil
}

// GetMerkleRoot restituisce il record di una radice dello storico.
func (s *SmartContract) GetMerkleRoot(ctx contractapi.TransactionContextInterface, height int, rootVal string) (*MerkleRootRecord, error) {
	root, err := canonicalField(rootVal)
	if err != nil {
		return nil, err
	}
	b, err := ctx.GetStub().GetState(rootKey(height, root))
	if err != nil {
		return nil, fmt.Errorf("failed to read from ledger: %v", err)
	}
	if b == nil {
		return nil, fmt.Errorf("la radice %s non esiste per l'altezza %d", rootVal, height)
	}
	var rec MerkleRootRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}
