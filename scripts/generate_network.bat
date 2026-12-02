@echo off
pushd "%~dp0..\network"
echo [DAPA] Generating Cryptographic Certificates (MSP)...
if exist crypto-config rmdir /s /q crypto-config
docker run --rm -v "%cd%:/fabric" -w /fabric hyperledger/fabric-tools:2.4 cryptogen generate --config=./crypto-config.yaml

echo [DAPA] Generating Genesis Block...
docker run --rm -v "%cd%:/fabric" -w /fabric -e FABRIC_CFG_PATH=/fabric hyperledger/fabric-tools:2.4 configtxgen -profile DapaGenesis -channelID system-channel -outputBlock ./genesis.block

echo [DAPA] Generating Channel Configuration Transaction...
docker run --rm -v "%cd%:/fabric" -w /fabric -e FABRIC_CFG_PATH=/fabric hyperledger/fabric-tools:2.4 configtxgen -profile DapaChannel -outputCreateChannelTx ./dapa-channel.tx -channelID dapa-channel

set DAPA_GEN_OK=1
for %%f in (genesis.block dapa-channel.tx) do (
    if not exist %%f set DAPA_GEN_OK=0
    if exist %%f\ set DAPA_GEN_OK=0
)
if not exist crypto-config\peerOrganizations set DAPA_GEN_OK=0
if "%DAPA_GEN_OK%"=="0" (
    echo [ERRORE] Artefatti di rete mancanti o non validi in network\
    popd
    exit /b 1
)
echo.
echo [SUCCESS] Network artifacts successfully generated!
popd
