@echo off
cd /d "%~dp0.."
echo =======================================================
echo [DAPA] Inizializzazione del Canale di Rete
echo =======================================================

echo.
echo [1/5] Creazione del dapa-channel sul nodo Orderer...
docker exec dapa_cli peer channel create -o orderer.dapa.com:7050 -c dapa-channel -f ./dapa-channel.tx --tls --cafile /opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/ordererOrganizations/dapa.com/orderers/orderer.dapa.com/msp/tlscacerts/tlsca.dapa.com-cert.pem

echo.
echo [2/5] RSU Peer si unisce al canale...
docker exec dapa_cli peer channel join -b dapa-channel.block --tls

echo.
echo [3/5] Manufacturer A Peer si unisce al canale...
docker exec -e "CORE_PEER_LOCALMSPID=ManufAMSP" -e "CORE_PEER_ADDRESS=peer0.manufa.dapa.com:8051" -e "CORE_PEER_MSPCONFIGPATH=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufa.dapa.com/users/Admin@manufa.dapa.com/msp" -e "CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufa.dapa.com/peers/peer0.manufa.dapa.com/tls/ca.crt" dapa_cli peer channel join -b dapa-channel.block --tls

echo.
echo [4/5] Manufacturer B Peer si unisce al canale...
docker exec -e "CORE_PEER_LOCALMSPID=ManufBMSP" -e "CORE_PEER_ADDRESS=peer0.manufb.dapa.com:9051" -e "CORE_PEER_MSPCONFIGPATH=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufb.dapa.com/users/Admin@manufb.dapa.com/msp" -e "CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufb.dapa.com/peers/peer0.manufb.dapa.com/tls/ca.crt" dapa_cli peer channel join -b dapa-channel.block --tls

echo.
echo [5/5] Transport Authority Peer si unisce al canale...
docker exec -e "CORE_PEER_LOCALMSPID=TransportMSP" -e "CORE_PEER_ADDRESS=peer0.transport.dapa.com:10051" -e "CORE_PEER_MSPCONFIGPATH=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/transport.dapa.com/users/Admin@transport.dapa.com/msp" -e "CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/transport.dapa.com/peers/peer0.transport.dapa.com/tls/ca.crt" dapa_cli peer channel join -b dapa-channel.block --tls

echo.
echo =======================================================
echo [SUCCESS] Tutti i nodi sono connessi al dapa-channel!
echo =======================================================