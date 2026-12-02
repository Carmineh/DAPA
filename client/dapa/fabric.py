"""Invocazione del chaincode DAPA tramite il container CLI di Fabric.

Ogni transazione viene firmata dall'identita' dell'organizzazione indicata
(parametro `org`): il chaincode controlla l'MSP del firmatario, quindi ogni
operazione deve essere eseguita dall'organizzazione che ne ha il ruolo:

    registrazione veicoli         -> manufa / manufb
    verifica prove (VerifyProof)  -> rsu
    testimoni di misconduct       -> rsu (user=1 e user=2: due RSU distinte)
    revoca, RequestReveal         -> transport (Law Enforcement nel prototipo)
    verification key, alberi      -> transport (admin=True)
    DKG e decifrature parziali    -> ogni validatore con la propria identita'
"""
import json
import subprocess
from dataclasses import dataclass

CLI_CONTAINER = 'dapa_cli'
CHANNEL = 'dapa-channel'
CHAINCODE = 'dapa_chaincode'
CRYPTO = '/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto'
ORDERER = 'orderer.dapa.com:7050'
ORDERER_CA = f'{CRYPTO}/ordererOrganizations/dapa.com/orderers/orderer.dapa.com/msp/tlscacerts/tlsca.dapa.com-cert.pem'


@dataclass(frozen=True)
class Org:
    key: str
    msp_id: str
    domain: str
    peer: str

    @property
    def peer_tls_ca(self):
        host = self.peer.split(':')[0]
        return f'{CRYPTO}/peerOrganizations/{self.domain}/peers/{host}/tls/ca.crt'

    def msp_path(self, admin=False, user=1):
        name = 'Admin' if admin else f'User{user}'
        return f'{CRYPTO}/peerOrganizations/{self.domain}/users/{name}@{self.domain}/msp'


ORGS = {
    'rsu': Org('rsu', 'RsuMSP', 'rsu.dapa.com', 'peer0.rsu.dapa.com:7051'),
    'manufa': Org('manufa', 'ManufAMSP', 'manufa.dapa.com', 'peer0.manufa.dapa.com:8051'),
    'manufb': Org('manufb', 'ManufBMSP', 'manufb.dapa.com', 'peer0.manufb.dapa.com:9051'),
    'transport': Org('transport', 'TransportMSP', 'transport.dapa.com', 'peer0.transport.dapa.com:10051'),
}

# Validatori e ascissa x della rispettiva quota della chiave di soglia (deve coincidere con
# ValidatorShareIndex in chaincode/access_control.go).
VALIDATOR_SHARE_INDEX = {'rsu': 1, 'manufa': 2, 'manufb': 3, 'transport': 4}

# Peer usati per l'endorsement (policy MAJORITY: 3 su 4).
ENDORSING_PEERS = ['rsu', 'manufa', 'manufb']


def _identity_env(org_key, admin, user=1):
    org = ORGS[org_key]
    return [
        '-e', f'CORE_PEER_LOCALMSPID={org.msp_id}',
        '-e', f'CORE_PEER_MSPCONFIGPATH={org.msp_path(admin, user)}',
    ]


def _args_json(fn, args):
    return json.dumps({'function': fn, 'Args': [str(a) for a in args]})


def invoke(fn, *args, org='rsu', admin=False, wait=True, user=1):
    """Invia una transazione (endorsement + ordering).

    Con wait=True attende il commit del blocco (--waitForEvent), quindi la
    latenza misurata include la finalita' e non serve aggiungere sleep.
    """
    cmd = ['docker', 'exec', *_identity_env(org, admin, user), CLI_CONTAINER,
           'peer', 'chaincode', 'invoke',
           '-o', ORDERER, '--ordererTLSHostnameOverride', 'orderer.dapa.com',
           '--tls', '--cafile', ORDERER_CA,
           '-C', CHANNEL, '-n', CHAINCODE]
    for p in ENDORSING_PEERS:
        cmd += ['--peerAddresses', ORGS[p].peer, '--tlsRootCertFiles', ORGS[p].peer_tls_ca]
    if wait:
        cmd.append('--waitForEvent')
    cmd += ['-c', _args_json(fn, args)]
    return subprocess.run(cmd, capture_output=True, text=True)


def query(fn, *args, org='rsu', admin=False):
    """Esegue una query (nessuna scrittura) sul peer della RSU con l'identita' di `org`."""
    cmd = ['docker', 'exec', *_identity_env(org, admin), CLI_CONTAINER,
           'peer', 'chaincode', 'query',
           '-C', CHANNEL, '-n', CHAINCODE,
           '-c', _args_json(fn, args)]
    return subprocess.run(cmd, capture_output=True, text=True)


def ok(res):
    return res.returncode == 0


def error_message(res):
    return (res.stderr or res.stdout or '').strip()


def query_json(fn, *args, org='rsu'):
    res = query(fn, *args, org=org)
    if not ok(res):
        raise RuntimeError(error_message(res))
    return json.loads(res.stdout.strip())
