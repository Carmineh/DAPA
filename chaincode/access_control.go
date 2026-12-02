package main

import (
	"fmt"
	"strings"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

// ============================================================================
// Access control (punto critico 2)
// ----------------------------------------------------------------------------
// Ogni funzione che modifica lo stato del ledger verifica l'identita' del
// chiamante tramite il suo certificato X.509 (MSP ID + ruolo NodeOU).
// L'identita' NON viene mai presa dagli argomenti della transazione, perche'
// gli argomenti sono scelti liberamente dal client e quindi falsificabili.
// ============================================================================

// MSP ID delle organizzazioni del consorzio (devono coincidere con configtx.yaml)
const (
	MspRSU       = "RsuMSP"
	MspManufA    = "ManufAMSP"
	MspManufB    = "ManufBMSP"
	MspTransport = "TransportMSP"
)

// Parametri dello schema di soglia: n = numero di validatori, t = quorum.
// n coincide con il numero di organizzazioni: ogni organizzazione custodisce
// esattamente una quota, quindi un singolo validatore non puo' mai
// contribuire con piu' di una quota.
const (
	NumValidators   = 4
	RevealThreshold = 3
)

// Ruoli applicativi -> organizzazioni autorizzate.
var (
	// Chi puo' registrare un veicolo (il costruttore che lo immatricola).
	RoleRegistrar = []string{MspManufA, MspManufB}
	// Chi puo' verificare le prove di autenticazione anonima (le RSU).
	RoleVerifier = []string{MspRSU}
	// Chi puo' revocare un veicolo (autorita' dei trasporti).
	RoleRevoker = []string{MspTransport}
	// Chi rappresenta la Law Enforcement nel prototipo e puo' aprire
	// una richiesta di de-anonimizzazione.
	RoleLawEnforcement = []string{MspTransport}
	// Chi custodisce una quota Shamir (tutte le organizzazioni del consorzio).
	RoleValidator = []string{MspRSU, MspManufA, MspManufB, MspTransport}
	// Chi puo' caricare le chiavi di verifica e inizializzare gli alberi Merkle (solo admin).
	RoleSetupAdmin = []string{MspTransport}
)

// ValidatorShareIndex associa ogni validatore all'ascissa x della sua quota Shamir.
var ValidatorShareIndex = map[string]int{
	MspRSU:       1,
	MspManufA:    2,
	MspManufB:    3,
	MspTransport: 4,
}

// getCallerMSP restituisce l'MSP ID del certificato che ha firmato la transazione.
func getCallerMSP(ctx contractapi.TransactionContextInterface) (string, error) {
	mspID, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return "", fmt.Errorf("impossibile leggere l'identita' del chiamante: %v", err)
	}
	return mspID, nil
}

// requireRole verifica che il chiamante appartenga a una delle organizzazioni autorizzate.
func requireRole(ctx contractapi.TransactionContextInterface, allowed []string, operation string) (string, error) {
	mspID, err := getCallerMSP(ctx)
	if err != nil {
		return "", err
	}
	for _, a := range allowed {
		if mspID == a {
			return mspID, nil
		}
	}
	return "", fmt.Errorf("ACCESSO NEGATO: l'organizzazione %s non e' autorizzata a eseguire %s (autorizzate: %s)",
		mspID, operation, strings.Join(allowed, ", "))
}

// requireAdmin verifica che il certificato del chiamante abbia ruolo NodeOU "admin".
func requireAdmin(ctx contractapi.TransactionContextInterface, operation string) error {
	cert, err := ctx.GetClientIdentity().GetX509Certificate()
	if err != nil || cert == nil {
		return fmt.Errorf("impossibile leggere il certificato del chiamante: %v", err)
	}
	for _, ou := range cert.Subject.OrganizationalUnit {
		if strings.EqualFold(ou, "admin") {
			return nil
		}
	}
	return fmt.Errorf("ACCESSO NEGATO: %s richiede un'identita' admin", operation)
}
