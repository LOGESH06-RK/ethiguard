# ETHIGUARD – Automated Web Security Platform

AI-powered automated web security and vulnerability assessment platform built with **FastAPI**, **SQLite**, **Scikit-learn** (plus optional **TensorFlow/Keras BiLSTM** trainer), **ReportLab**, a **runnable responsive Web Dashboard** served directly by FastAPI, and a **Flutter / Dart Material 3** frontend codebase (`frontend_flutter/`).

> **Documentation Note:** `FINAL_STEM_DOCUMENTATION1.pdf` was not present in the workspace when this build started; the architecture and modules implement the full Master Development Prompt specifications and can be refined once the PDF is added.

---

## Key Capabilities

1. **Authorized Live Website Reconnaissance (`url` mode)**
   - Strict SSRF & DNS rebinding protection (blocks loopback, private RFC1918, link-local, metadata, CGNAT, and unsafe schemes; validates every redirect hop).
   - WHOIS lookup, DNS A/MX/NS resolution, `crt.sh` subdomain discovery with DNS reachability checks (never assumes unresolved subdomains are live).
   - Optional Nmap integration (auto-detects whether `nmap` is installed and honestly reports when unavailable).
   - HTTPS/TLS certificate inspection, HTTP security header & cookie flag auditing, `robots.txt` & `sitemap.xml` discovery, technology fingerprinting, and same-origin BeautifulSoup crawling (pages, forms, parameters, endpoints).
   - Strictly non-destructive passive checks (no exploit payloads, no production mutations).

2. **Isolated ZIP Static Source Code Analysis (`zip` mode)**
   - Hardened archive guard: validates ZIP magic bytes, size/count limits, rejects zip-slip (`..` / absolute paths), symlinks, encrypted archives, and decompression bombs.
   - Extracts to an isolated temporary directory removed after scanning; **never executes uploaded code**.
   - Python AST checks + multi-language security rules (SQLi, XSS, Command Injection, Path Traversal, Hardcoded Credentials/Keys, Weak Cryptography, Insecure Auth/JWT, Insecure Config, Unsafe Deserialization, Unsafe File Uploads).
   - Dependency manifest parser (`requirements.txt`, `package.json`, `pubspec.yaml`) with live OSV vulnerability database lookup (`api.osv.dev`).

3. **AI-Powered Vulnerability Detection Engine**
   - Real Scikit-learn hybrid pipeline trained on Python 3.14 (`ETHIGUARD Curated Baseline Corpus v1.0`, 196 unique deduplicated multi-language snippets across 10 classes, stratified 75/25 split with zero leakage):
     - **Binary RandomForestClassifier** (`Safe` vs `Vulnerable`)
     - **Multi-Class Neural Network (`MLPClassifier`)** selected by held-out weighted F1 over `LogisticRegression`
   - Real held-out metrics (Accuracy, Precision, Recall, F1, Confusion Matrix) saved to `backend/app/ai_engine/artifacts/evaluation_report.json` and SQLite `ai_model_metadata`.
   - Includes optional `train_tensorflow.py` (Keras Bidirectional LSTM) for Python 3.10–3.12 environments where TensorFlow is installed.

4. **Validation, CVSS Risk Scoring & Reporting**
   - Evidence-backed statuses (`Confirmed`, `Suspected`, `Unverified`, `False Positive`, `No vulnerability detected`).
   - CVSS v3.1 baseline scoring mapped to CWE & OWASP Top 10. **AI confidence is stored and displayed separately from CVSS severity.** Never fabricates CVE IDs.
   - Generates real downloadable **PDF** (ReportLab), interactive filterable **HTML**, and **JSON** reports from SQLite records.

---

## Quick Start (Windows PowerShell)

```powershell
# 1. Start the backend + runnable Web Dashboard (trains AI models automatically if missing)
.\start.ps1
```

Open **http://127.0.0.1:8000** in your browser.

### Manual Backend Setup

```powershell
cd backend
pip install -r requirements.txt
python -m app.ai_engine.training.train_sklearn
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Running the Flutter / Dart Web App (Optional, requires Flutter SDK)

Flutter SDK was not installed on this machine at build time (only Dart SDK 3.13.2). Once Flutter SDK is installed:

```powershell
cd frontend_flutter
flutter pub get
flutter run -d chrome
```

---

## Running Automated Tests

```powershell
cd backend
pytest -v
```

---

## Environment Variables

Copy `backend/.env.example` to `backend/.env` to customize `ETHIGUARD_SECRET_KEY`, `ETHIGUARD_CORS_ORIGINS`, ZIP limits, crawl limits, and rate limits. Never commit `.env` or `.runtime_secret`.

---

## Honest Limitations

- **Bundled AI Corpus:** The included curated baseline corpus (~196 unique multi-language snippets) validates the real end-to-end training, evaluation, and inference pipeline; retrain on larger public datasets (e.g., NIST Juliet, Big-Vul, DiverseVul) for production-grade generalization.
- **Optional External Tools:** `nmap`, `playwright`, `OWASP ZAP`, and `tensorflow` are optional integrations not installed in the base Python 3.14 environment and are reported honestly via `/api/health` and scan logs.
- **Active Exploitation Restricted:** ETHIGUARD deliberately prohibits destructive exploitation against public hosts; deep code-level analysis should use the offline ZIP assessment workflow.
- **Reinforcement Learning:** Not included as an operational module because no isolated RL training environment is bundled.
