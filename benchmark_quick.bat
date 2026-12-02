@echo off
cd /d "%~dp0client"
echo Benchmark RAPIDO di DAPA: verifica che tutta la pipeline funzioni (circa 5-10 minuti).
python benchmark.py --quick
echo.
echo Report: docs\PERFORMANCE_REPORT.md
pause
