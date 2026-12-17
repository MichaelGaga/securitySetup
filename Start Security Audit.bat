@echo off
cd /d "%~dp0"
if not exist .venv (
  echo First run: setting up, this takes a few minutes...
  py -3 -m venv .venv
  .venv\Scripts\python -m pip install -r requirements.txt
)
start "" .venv\Scripts\pythonw run.py %*
