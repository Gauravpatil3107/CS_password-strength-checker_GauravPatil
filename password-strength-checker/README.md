# PassGuard — Password Strength Checker & Secure Generator

**Author:** Gaurav Patil  
**Domain:** Cyber Security Awareness (Capstone Project)  
**Problem Statement:** Many users are unaware of how to create strong passwords, making their accounts vulnerable to hacking.

---

## Overview

**PassGuard** is a full-stack web application built with Python, Flask, and SQLite that evaluates password security in real time, identifies hidden vulnerabilities (common dictionary words, leetspeak substitutions, keyboard walks, repeated characters, and embedded years), estimates brute-force crack times, and generates cryptographically random passwords and Diceware-style passphrases.

All audit telemetry is stored using a **zero-plaintext architecture**—PassGuard never saves evaluated passwords in the database, and user credentials are protected with salted **PBKDF2-HMAC-SHA256** (600,000 iterations).

---

## Key Features

- **Live Password Strength & Entropy Analyzer:** Calculates raw and effective Shannon entropy, checks 4 character classes, detects leetspeak/dictionary patterns (e.g., `P@ssw0rd123`), keyboard sequences (`qwerty`), repeats, and years, and estimates crack times across throttled online, slow offline hash, and fast GPU attack scenarios.
- **CSPRNG Password & Passphrase Generator:** Uses Python's `secrets` module to create customizable random passwords (8–40 characters, ambiguous-character exclusion) and memorable multi-word passphrases.
- **User Registration & Salted Authentication:** Supports account registration and login backed by `werkzeug.security` salted PBKDF2-SHA256 password hashing.
- **Security Audit & Telemetry Dashboard:** Visualizes rating distribution, top vulnerability tags, and recent anonymized audit logs persisted in SQLite.
- **Backend Data Inspector:** Displays live SQLite tables (`users` and `audit_logs`) demonstrating secure hash storage and anonymized metrics.
- **Cyber Security Awareness Guide:** Summarizes practical password hygiene standards aligned with NIST SP 800-63B.

---

## Technology Stack

- **Backend:** Python 3.14, Flask 3.1.3, Werkzeug 3.1.9
- **Database:** SQLite 3 (`passguard.db`)
- **Frontend:** HTML5, CSS3, Vanilla JavaScript (Fetch API), Jinja2
- **Testing:** Python `unittest` + Flask Test Client

---

## Project Structure

```text
password-strength-checker/
├── app.py                  # Flask application routes and JSON APIs
├── password_engine.py      # Entropy, pattern detection, and CSPRNG generators
├── database.py             # SQLite schema, salted auth, and audit logging
├── requirements.txt        # Python dependencies
├── static/
│   ├── styles.css          # Responsive dark cybersecurity UI styles
│   └── app.js              # Live analyzer & generator client logic
├── templates/
│   ├── base.html
│   ├── index.html          # Analyzer & Generator workspace
│   ├── dashboard.html      # Security Audit & Telemetry Dashboard
│   ├── backend_data.html   # Live SQLite Backend Data Inspector
│   ├── resources.html      # Cyber Security Awareness Guide
│   └── auth.html           # Login / Register pages
├── tests/
│   └── test_app.py         # Unit and integration test suite
└── screenshots/            # Application proof-of-work screenshots
```

---

## Setup & Running Locally

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run automated tests
python -m unittest discover -s tests -v

# 3. Start the web application
python app.py
```

Open `http://127.0.0.1:5050` in your browser.
