# PhishSentry AI — Anoosha

AI-Powered Phishing & Social Engineering Detection Platform.

## Current phase
A polished, functional GUI-first prototype designed to grow into an FYP.

## Features
- Hybrid AI detection: local ML + explainable security rules
- Email, URL and message analysis
- Social-engineering signal detection
- Suspicious URL structure checks
- Attachment filename risk checks
- Risk score, severity and verdict
- Explainable findings
- Local SQLite scan history
- Dashboard analytics
- JSON report export
- Built-in FYP roadmap

## Run on Windows
1. Install Python 3.10 or newer.
2. Extract the ZIP.
3. Double-click `start_windows.bat`.
4. Open `http://127.0.0.1:5000` if the browser does not open automatically.

## Manual run
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

## Important
This is a defensive cybersecurity prototype. The starter ML dataset is deliberately small so the GUI can demonstrate a real local classifier without external APIs. For an FYP, replace it with larger verified datasets and formal evaluation.
