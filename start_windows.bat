@echo off
title PhishSentry AI - Anoosha
echo.
echo ================================================
echo        PhishSentry AI - ANOOSHA
echo ================================================
echo.
if not exist ".venv" (
  echo [1/3] Creating virtual environment...
  python -m venv .venv
)
call .venv\Scripts\activate
echo [2/3] Installing requirements...
python -m pip install --upgrade pip >nul
pip install -r requirements.txt
echo [3/3] Starting PhishSentry AI...
start "" http://127.0.0.1:5000
python app.py
pause
