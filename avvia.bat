@echo off
REM Packet Tracer Examiner - doppio clic: interfaccia grafica; da terminale: avvia.bat file.pkt
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (py -3 -m ptexaminer %*) else (python -m ptexaminer %*)
if errorlevel 1 pause
