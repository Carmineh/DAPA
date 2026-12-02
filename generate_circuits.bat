@echo off
cd /d "%~dp0"
echo Rigenerazione dei circuiti ZoKrates (altezze 8, 16, 24) e del trusted setup...
python circuits\generate_circuits.py
echo.
echo Ora rilancia startup.bat: le nuove verification key richiedono un ledger pulito.
pause
