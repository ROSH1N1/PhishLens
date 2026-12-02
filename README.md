# PhishLens — Explainable Phishing Triage

An educational, rule-based Flask prototype that inspects pasted email text and URLs for suspicious indicators.

## Features
- Email text triage using transparent keyword/rule checks
- URL parsing without visiting the URL
- Explainable findings and a simple 0–100 prioritization score
- Suggested analyst follow-up actions
- Responsive dark interface

## Run locally (Kali Linux / Linux)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open `http://127.0.0.1:5000` in your browser.

If your system blocks venv creation, install the OS package for Python venv first (on Kali/Debian, usually `sudo apt install python3-venv`).

## Safe testing
Use synthetic examples and reserved/example domains. Do not paste real credentials, confidential emails, or sensitive personal data. The app never opens URLs and makes no external reputation checks.

## Important limitations
- This is a simple rules-based educational prototype, not a production phishing classifier.
- Scores are heuristic prioritization values, not probabilities.
- Benign content can trigger rules; malicious content can evade them.
- HTTPS, URL length, TLDs, keywords, and sender text are not proof of phishing.
- Sender identity is not authenticated by this app; it does not validate SPF, DKIM, or DMARC.
- It does not safely detonate attachments, browse URLs, or query threat-intelligence feeds.

## Suggested interview demo
1. Submit a synthetic email containing urgency language and a link to `http://example.test/login`.
2. Show the triggered rules and explain each one.
3. Submit a benign sample and compare the result.
4. Explain limitations and what a production version would add (SPF/DKIM/DMARC checks, reputation feeds, authentication, audit logging, stronger URL parsing, test coverage).
