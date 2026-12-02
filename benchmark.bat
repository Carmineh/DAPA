@echo off
setlocal
cd /d "%~dp0"
if not exist logs mkdir logs
echo ===================================================================
echo  Benchmark COMPLETO di DAPA: due configurazioni del BatchTimeout
echo  (2s = default di Fabric, 250ms = configurazione per V2X).
echo  Durata stimata: 2-3 ore. Non chiudere questa finestra.
echo ===================================================================

for %%B in (2s 250ms) do (
    echo.
    echo ### Configurazione BatchTimeout = %%B
    python client\set_batch_timeout.py %%B || goto :errore
    echo [1/3] Riavvio della rete, log in logs\startup_bt%%B.log ...
    call startup.bat < nul > logs\startup_bt%%B.log 2>&1
    pushd client
    echo [2/3] Controllo end-to-end...
    python check.py --no-pause || (popd & goto :errore)
    echo [3/3] Benchmark...
    python benchmark.py --label bt%%B || (popd & goto :errore)
    popd
)

echo.
echo ### Report con il confronto tra le due configurazioni
pushd client
python report.py --labels bt250ms bt2s || (popd & goto :errore)
popd
python client\set_batch_timeout.py 2s
echo.
echo FATTO. Report: docs\PERFORMANCE_REPORT.md   Dati grezzi: results\
echo NOTA: la rete in esecuzione usa ancora 250ms; il prossimo startup usera' 2s.
pause
exit /b 0

:errore
echo.
echo [ERRORE] Benchmark interrotto: vedi l'output qui sopra e i file in logs\
python client\set_batch_timeout.py 2s
pause
exit /b 1
