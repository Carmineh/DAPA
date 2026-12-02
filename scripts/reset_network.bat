@echo off
cd /d "%~dp0.."
echo =======================================================
echo [DAPA] Pulizia totale e rigenerazione della rete
echo =======================================================

echo.
echo [1/4] Spegnimento dei container e rimozione volumi orfani...
docker rm -f dapa_cli >nul 2>&1
for /f %%i in ('docker ps -aq --filter "name=dev-peer"') do docker rm -f %%i >nul 2>&1
for /f %%i in ('docker images -q "dev-peer*"') do docker rmi -f %%i >nul 2>&1
docker-compose down -v --remove-orphans

echo.
echo [2/4] Rimozione vecchi artefatti e certificati...
if exist network\crypto-config rmdir /s /q network\crypto-config
if exist network\genesis.block\ rmdir /s /q network\genesis.block
if exist network\genesis.block del /q network\genesis.block
if exist network\dapa-channel.tx\ rmdir /s /q network\dapa-channel.tx
if exist network\dapa-channel.tx del /q network\dapa-channel.tx
if exist network\dapa-channel.block\ rmdir /s /q network\dapa-channel.block
if exist network\dapa-channel.block del /q network\dapa-channel.block
if exist client\.wallet rmdir /s /q client\.wallet
if exist client\.validators rmdir /s /q client\.validators
if exist circuits\height_8\runtime rmdir /s /q circuits\height_8\runtime
if exist circuits\height_16\runtime rmdir /s /q circuits\height_16\runtime
if exist circuits\height_24\runtime rmdir /s /q circuits\height_24\runtime

echo.
echo [3/4] Generazione dei nuovi artefatti...
call .\scripts\generate_network.bat
if errorlevel 1 (
    echo.
    echo [ERRORE] Generazione degli artefatti fallita: la rete NON viene avviata.
    exit /b 1
)

echo.
echo [4/4] Avvio della rete pulita...
docker-compose up -d

echo.
echo =======================================================
echo ATTENDERE 10 SECONDI PER L'AVVIO DEI SERVIZI...
echo =======================================================
ping 127.0.0.1 -n 11 > nul

echo.
echo Avvio join_channel.bat...
call .\scripts\join_channel.bat
