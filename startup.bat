@echo off
setlocal
cd /d "%~dp0"

echo =======================================================
echo [DAPA] Avvio Completo della Rete DAPA Network
echo =======================================================
echo.

:: 1. Reset, generate certs, boot containers, and join channel
echo [1/3] Resetting network, generating certificates, and joining channel...
call .\scripts\reset_network.bat
if errorlevel 1 (
    echo [ERRORE] Reset della rete fallito: avvio interrotto.
    exit /b 1
)

echo.
echo [2/3] Deploying Smart Contract (dapa_chaincode)...
call .\scripts\deploy_chaincode.bat

echo.
echo [3/3] Setup on-chain: alberi Merkle e verification key...
pushd client
python setup.py
popd

echo.
echo =======================================================
echo [SUCCESS] Rete DAPA avviata e Chaincode pronto per l'uso!
echo =======================================================
pause
