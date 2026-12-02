@echo off
echo =======================================================
echo [DAPA] Deploy Definitivo dello Smart Contract (V2)
echo =======================================================

echo.
echo [1/4] Pacchettizzazione del Chaincode...
docker exec dapa_cli peer lifecycle chaincode package dapa_chaincode.tar.gz --path /opt/gopath/src/chaincode/ --lang golang --label dapa_chaincode_1.0

echo.
echo [2/4] Installazione sui Nodi Peer...
echo - RSU...
docker exec dapa_cli peer lifecycle chaincode install dapa_chaincode.tar.gz

echo - Manufacturer A...
docker exec -e "CORE_PEER_LOCALMSPID=ManufAMSP" -e "CORE_PEER_ADDRESS=peer0.manufa.dapa.com:8051" -e "CORE_PEER_TLS_ENABLED=true" -e "CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufa.dapa.com/peers/peer0.manufa.dapa.com/tls/ca.crt" -e "CORE_PEER_MSPCONFIGPATH=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufa.dapa.com/users/Admin@manufa.dapa.com/msp" dapa_cli peer lifecycle chaincode install dapa_chaincode.tar.gz

echo - Manufacturer B...
docker exec -e "CORE_PEER_LOCALMSPID=ManufBMSP" -e "CORE_PEER_ADDRESS=peer0.manufb.dapa.com:9051" -e "CORE_PEER_TLS_ENABLED=true" -e "CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufb.dapa.com/peers/peer0.manufb.dapa.com/tls/ca.crt" -e "CORE_PEER_MSPCONFIGPATH=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufb.dapa.com/users/Admin@manufb.dapa.com/msp" dapa_cli peer lifecycle chaincode install dapa_chaincode.tar.gz

echo - Transport Authority...
docker exec -e "CORE_PEER_LOCALMSPID=TransportMSP" -e "CORE_PEER_ADDRESS=peer0.transport.dapa.com:10051" -e "CORE_PEER_TLS_ENABLED=true" -e "CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/transport.dapa.com/peers/peer0.transport.dapa.com/tls/ca.crt" -e "CORE_PEER_MSPCONFIGPATH=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/transport.dapa.com/users/Admin@transport.dapa.com/msp" dapa_cli peer lifecycle chaincode install dapa_chaincode.tar.gz

echo.
echo Recupero del Package ID (Sintassi corretta)...
for /f "tokens=3 delims=, " %%a in ('docker exec dapa_cli peer lifecycle chaincode queryinstalled ^| findstr "Package ID"') do set CC_PACKAGE_ID=%%a
echo Package ID trovato: %CC_PACKAGE_ID%

echo.
echo [3/4] Approvazione da parte delle Organizzazioni (tutte e 4 le organizzazioni)...
echo - RSU approva...
docker exec dapa_cli peer lifecycle chaincode approveformyorg -o orderer.dapa.com:7050 --ordererTLSHostnameOverride orderer.dapa.com --channelID dapa-channel --name dapa_chaincode --version 1.0 --package-id %CC_PACKAGE_ID% --sequence 1 --tls --cafile /opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/ordererOrganizations/dapa.com/orderers/orderer.dapa.com/msp/tlscacerts/tlsca.dapa.com-cert.pem

echo - Manufacturer A approva...
docker exec -e "CORE_PEER_LOCALMSPID=ManufAMSP" -e "CORE_PEER_ADDRESS=peer0.manufa.dapa.com:8051" -e "CORE_PEER_TLS_ENABLED=true" -e "CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufa.dapa.com/peers/peer0.manufa.dapa.com/tls/ca.crt" -e "CORE_PEER_MSPCONFIGPATH=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufa.dapa.com/users/Admin@manufa.dapa.com/msp" dapa_cli peer lifecycle chaincode approveformyorg -o orderer.dapa.com:7050 --ordererTLSHostnameOverride orderer.dapa.com --channelID dapa-channel --name dapa_chaincode --version 1.0 --package-id %CC_PACKAGE_ID% --sequence 1 --tls --cafile /opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/ordererOrganizations/dapa.com/orderers/orderer.dapa.com/msp/tlscacerts/tlsca.dapa.com-cert.pem

echo - Manufacturer B approva...
docker exec -e "CORE_PEER_LOCALMSPID=ManufBMSP" -e "CORE_PEER_ADDRESS=peer0.manufb.dapa.com:9051" -e "CORE_PEER_TLS_ENABLED=true" -e "CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufb.dapa.com/peers/peer0.manufb.dapa.com/tls/ca.crt" -e "CORE_PEER_MSPCONFIGPATH=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufb.dapa.com/users/Admin@manufb.dapa.com/msp" dapa_cli peer lifecycle chaincode approveformyorg -o orderer.dapa.com:7050 --ordererTLSHostnameOverride orderer.dapa.com --channelID dapa-channel --name dapa_chaincode --version 1.0 --package-id %CC_PACKAGE_ID% --sequence 1 --tls --cafile /opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/ordererOrganizations/dapa.com/orderers/orderer.dapa.com/msp/tlscacerts/tlsca.dapa.com-cert.pem

echo - Transport Authority approva...
docker exec -e "CORE_PEER_LOCALMSPID=TransportMSP" -e "CORE_PEER_ADDRESS=peer0.transport.dapa.com:10051" -e "CORE_PEER_TLS_ENABLED=true" -e "CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/transport.dapa.com/peers/peer0.transport.dapa.com/tls/ca.crt" -e "CORE_PEER_MSPCONFIGPATH=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/transport.dapa.com/users/Admin@transport.dapa.com/msp" dapa_cli peer lifecycle chaincode approveformyorg -o orderer.dapa.com:7050 --ordererTLSHostnameOverride orderer.dapa.com --channelID dapa-channel --name dapa_chaincode --version 1.0 --package-id %CC_PACKAGE_ID% --sequence 1 --tls --cafile /opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/ordererOrganizations/dapa.com/orderers/orderer.dapa.com/msp/tlscacerts/tlsca.dapa.com-cert.pem

echo.
echo [4/4] Attivazione (Commit) dello Smart Contract sul Canale...
docker exec dapa_cli peer lifecycle chaincode commit -o orderer.dapa.com:7050 --ordererTLSHostnameOverride orderer.dapa.com --channelID dapa-channel --name dapa_chaincode --version 1.0 --sequence 1 --tls --cafile /opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/ordererOrganizations/dapa.com/orderers/orderer.dapa.com/msp/tlscacerts/tlsca.dapa.com-cert.pem --peerAddresses peer0.rsu.dapa.com:7051 --tlsRootCertFiles /opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/rsu.dapa.com/peers/peer0.rsu.dapa.com/tls/ca.crt --peerAddresses peer0.manufa.dapa.com:8051 --tlsRootCertFiles /opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufa.dapa.com/peers/peer0.manufa.dapa.com/tls/ca.crt --peerAddresses peer0.manufb.dapa.com:9051 --tlsRootCertFiles /opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/manufb.dapa.com/peers/peer0.manufb.dapa.com/tls/ca.crt

echo.
echo =======================================================
echo [SUCCESS] Smart Contract distribuito e attivo!
echo =======================================================
pause