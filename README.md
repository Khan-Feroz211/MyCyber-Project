# MyCyber - Open-Source DLP Platform

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-8b5cf6?style=flat" />
  <img src="https://img.shields.io/badge/backend-Django%20%2B%20DRF-092e20?style=flat" />
  <img src="https://img.shields.io/badge/frontend-React%2018-61dafb?style=flat" />
  <img src="https://img.shields.io/badge/docker-ready-8b5cf6?style=flat" />
  <img src="https://img.shields.io/badge/made%20in-Pakistan-005534?style=flat" />
</p>

<p align="center">
  <strong>Enterprise-grade Data Loss Prevention with real-time threat scanning, LLM-aware content filtering, and zero-trust access control.</strong>
</p>

<p align="center">
  <img src="docs/images/website-screenshot.png" alt="MyCyber DLP website landing page" width="900" />
</p>

## What is MyCyber?

MyCyber is a self-hostable, open-source Data Loss Prevention platform built for organisations that cannot afford to lose sensitive data. It scans files, text, API calls, and LLM prompts in real time — detecting PII, credentials, financial data, and prompt injection attempts before they leave the perimeter.

```
User uploads file / sends LLM prompt
        |
  Pre-scan (prompt injection check)
        |
  40+ DLP rule engine (regex)
        |
  PII | Credentials | Financial | Malware
        |
  Score -> Alert -> Notify Admin
        |
  Post-scan LLM response check
```

## Features

| Category | Capability |
|---|---|
| **Scanning** | 40+ DLP rule categories — CNIC, IBAN, API keys, passwords, PII, SQL injection, file types (txt, pdf, docx, csv, json, log, xml, eml), network payload scanning |
| **LLM DLP** | Pre/post-scan pipeline with auto-redaction and auto-deactivation (lazy LLM HTTP calls) |
| **Auth** | JWT access tokens, refresh tokens, TOTP MFA, RBAC (viewer / analyst / admin), session timeout (HTTP 419) |
| **Security** | AES-256-GCM field encryption (KMS with key-version rotation), immutable hash-chained audit log, security audit events |
| **Alerts** | Alert list, acknowledge, acknowledge-all, review, delete; WebSocket routing (channels) |
| **Billing** | Plan limits (Free / Pro / Enterprise), Safepay checkout, webhook HMAC verification |
| **Scheduling** | Scheduled scan CRUD + Celery beat task (run-now, toggle) |
| **Incidents** | Report export (CSV / HTML / JSON) + filesystem quarantine (list / get / release / download / delete / upload) |
| **Monitoring** | Prometheus + Grafana (docker-compose) |
| **Deployment** | Docker Compose, Helm chart, Kubernetes manifests |

## Quick Start

### Prerequisites
- Docker & Docker Compose
- Node.js 20+ (for the frontend dev server)
- Python 3.11+ (for backend dev)

### 1. Clone
```bash
git clone https://github.com/Khan-Feroz211/MyCyber-Project.git
cd MyCyber-Project
```

### 2. Configure environment
```bash
cp .env.docker.example .env.docker
# Edit .env.docker — set DJANGO_SECRET_KEY, JWT_SECRET_KEY,
# ENCRYPTION_MASTER_KEY, SAFEPAY_SECRET_KEY, SMTP config, etc.
```

### 3. Start (Docker Compose)
```bash
docker-compose up -d
```

### 4. Open
| Service | URL |
|---|---|
| Frontend | http://localhost:80 |
| Backend API | http://localhost:8000/api/v1/ |
| API Docs (DRF Spectacular) | http://localhost:8000/api/docs/ |
| Grafana | http://localhost:3001 |
| MLflow | http://localhost:5001 |

### Local backend development

```bash
cd backend_django
pip install -r requirements.txt
# then set the required env vars (see backend_django/README.md)
python manage.py migrate --settings=mycyber.settings.dev --no-input
python manage.py runserver 127.0.0.1:8000 --settings=mycyber.settings.dev
```

### Local frontend development

From the project root:

```bash
npm run install:frontend
npm run dev
```

The root `npm run dev` command forwards to the Vite app inside `frontend`.

### Tests

The backend has a hermetic Django test suite (SQLite in-memory, no external services required):

```bash
cd backend_django
python manage.py test --settings=mycyber.settings.test
```

Or simply: `make test`

## Architecture

```
            React SPA (Vite)
   Tailwind · framer-motion · Recharts
                  | HTTPS / WebSocket
        Django + Django REST Framework (backend_django)
   JWT Auth · RBAC · TOTP MFA · Audit log
        |                    |
  DLP Engine          LLM Pipeline
   regex rules         pre/post-scan
   file/network scan   scheduled scans (Celery)
        |                    |
   PostgreSQL          Redis (broker/cache) + Channels layer
```

- **Backend** (`backend_django/` again refers to the Django project root): Django REST Framework API under `/api/v1/`, apps for accounts, audit, scans, alerts, llm, billing, scheduling, incidents, plus shared services (KMS, field encryption, MFA, audit log, email service, scanner).
- **Frontend** (`frontend/`): React 18 + Vite + Tailwind.

## Security & Compliance

- **Authn/authz**: JWT access tokens, refresh tokens, TOTP MFA, RBAC (viewer / analyst / admin), session timeout (HTTP 419).
- **Encryption at rest**: AES-256-GCM field encryption for MFA secrets, Safepay tokens/trackers and LLM prompts; key-version rotation.
- **Audit**: immutable, hash-chained `AuditLogEntry` (HMAC-SHA256); `verify_chain()` for tamper detection.
- **Docs**: `backend_django/SECURITY_ARCHITECTURE.md`, `backend_django/docs/compliance/` (SOC2 + ISO 27001 control mapping).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

MIT — see [LICENSE](LICENSE).
