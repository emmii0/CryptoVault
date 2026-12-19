@echo off
cd /d "%~dp0"
py -3 -m venv .venv || goto fail
.venv\Scripts\python.exe -m pip install -r requirements.txt || goto fail
echo Setup complete. Run run.bat
pause
exit /b 0
:fail
echo Setup failed. Install Python with the Python launcher and Tkinter, then retry.
pause
exit /b 1
