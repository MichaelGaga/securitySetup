@echo off
cd /d "%~dp0"
echo Building Security Audit.exe - this takes about 5 minutes the first time.
where py >nul 2>nul || (echo Python isn't installed. Get it from python.org, tick "Add to PATH", then run this again. & pause & exit /b 1)
if not exist .venv py -3 -m venv .venv
.venv\Scripts\python -m pip install --upgrade pip >nul
.venv\Scripts\python -m pip install -r requirements.txt pyinstaller || (echo Install failed. & pause & exit /b 1)
.venv\Scripts\pyinstaller --noconfirm secaudit.spec || (echo Build failed. & pause & exit /b 1)
"dist\Security Audit\Security Audit.exe" --selftest >nul 2>nul
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\Security Audit.lnk'); $s.TargetPath='%~dp0dist\Security Audit\Security Audit.exe'; $s.WorkingDirectory='%~dp0dist\Security Audit'; $s.IconLocation='%~dp0dist\Security Audit\Security Audit.exe,0'; $s.Save()"
echo.
echo Done. "Security Audit" is on your desktop.
start "" "dist\Security Audit\Security Audit.exe"
