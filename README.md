<div align="center">
  <h1>🛡️ GhostPhish</h1>
  <p><strong>Enterprise AI-Powered Phishing Detection Platform</strong></p>
  <p>Multi-layered threat analysis engine protecting organizations from phishing, malware, and social engineering attacks.</p>

  <p>
    <img src="https://img.shields.io/badge/python-3.8+-blue.svg" />
    <img src="https://img.shields.io/badge/license-MIT-green.svg" />
    <img src="https://img.shields.io/badge/platform-SaaS-purple.svg" />
    <img src="https://img.shields.io/badge/docker-ready-blue.svg" />
  </p>
</div>

---

## 🚀 Overview

GhostPhish is an enterprise-grade phishing detection and threat analysis platform built for security teams. Unlike services that proxy scan requests through external reputation APIs, GhostPhish is designed around a **first-party, multi-layered detection architecture** that runs on your infrastructure and keeps investigative workflows under your control.

This repository contains the SaaS application foundation for GhostPhish 2.0:

- Multi-tenant Flask application using the application factory pattern
- Persistent storage for organizations, users, scans, and API credentials
- Session authentication for analysts and administrators
- Versioned REST API for integrations and automation
- Dashboard views for scan history, analytics, and settings
- Dockerized local deployment with PostgreSQL and Redis
- Browser extension support through the existing `extension/` directory

> Note: this refactor establishes the production-ready platform structure and ships **mock scan results** so UI, API, auth, and persistence flows can be developed in parallel. The custom detection engine will plug into the scanner layer in the next phase.

---

## ✨ Key Features

### 🔍 Multi-Layer Detection Engine

GhostPhish is built to support a layered decision model rather than a single binary reputation lookup:

- **URL Analysis** — entropy scoring, suspicious keyword checks, path complexity inspection, redirect chaining indicators
- **Domain Reputation** — domain age weighting, infrastructure freshness, registrar signals, DNS anomalies
- **Content Analysis** — login form discovery, credential lure detection, impersonation markers, risky attachment profiling
- **ML Scoring** — feature-based scoring pipeline combining multiple phishing indicators into a single risk score
- **Threat Intelligence** — built-in blocklists and open ecosystem sources, designed for self-hosted enrichment

### 🏢 Enterprise Dashboard

- Multi-tenant organization model with role-based access
- Dark-mode dashboard tailored for analyst workflows
- Scan history with filtering and pagination
- Risk distribution and analytics placeholders ready for charting upgrades
- Organization settings, team management, and API key lifecycle controls

### 🔌 REST API

- Versioned endpoints under `/api/v1`
- API key authentication with org-aware rate limiting
- URL, file, and text scanning flows
- Consistent JSON envelope for success and error responses
- Ready to extend with bulk operations, webhooks, and async jobs

### 🌐 Browser Extension

- Existing extension directory preserved for future integration work
- Ideal for browser-side URL capture and real-time warnings
- Platform-ready for Chrome/Firefox parity in future releases

### 🐳 Deployment Ready

- App factory + environment-based config classes
- Gunicorn entrypoint via `wsgi.py`
- Dockerfile for containerized deployment
- `docker-compose.yml` for app + PostgreSQL + Redis stack
- `.env.example` for environment onboarding

---

## 📦 Quick Start

### Docker (Recommended)

1. Clone the repository:

```bash
git clone https://github.com/Zghost223/GhostPhish2.0.git
cd GhostPhish2.0
```

2. Copy the environment file:

```bash
cp .env.example .env
```

3. Adjust secrets and database settings in `.env`.

4. Build and start the stack:

```bash
docker compose up --build
```

5. Open the application:

- Web UI: `http://localhost:8000`
- PostgreSQL: `localhost:5432`
- Redis: `localhost:6379`

6. Create your first tenant by visiting `/register`.

### Manual Installation

1. Create a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Copy and edit environment variables:

```bash
cp .env.example .env
```

4. For local development, point `DATABASE_URL` at SQLite or PostgreSQL. Example SQLite dev setup:

```bash
export FLASK_ENV=development
export DATABASE_URL=sqlite:///ghostphish_dev.db
```

5. Initialize migrations:

```bash
flask --app wsgi:app db init
flask --app wsgi:app db migrate -m "initial schema"
flask --app wsgi:app db upgrade
```

6. Start the application:

```bash
python wsgi.py
```

Then open `http://127.0.0.1:5000` in your browser.

---

## 🏗️ Architecture

GhostPhish 2.0 follows a modular Flask SaaS architecture.

### Application Layers

- `app/__init__.py` — Flask application factory and blueprint registration
- `app/config.py` — development, production, and test configuration classes
- `app/extensions.py` — centralized extension instances (DB, JWT, limiter, login manager, CORS, migrations)
- `app/models/` — ORM layer for organizations, users, scans, and API keys
- `app/auth/` — session authentication and profile management
- `app/scanner/` — scan routes and detection engine integration boundary
- `app/dashboard/` — analyst-facing pages and operational views
- `app/api/` — versioned REST endpoints and API middleware
- `app/templates/` — Jinja2 templates for web UI
- `app/static/` — production CSS, JavaScript, and media assets

### Multi-Tenant Data Model

GhostPhish is designed around organization-scoped isolation:

- **Organization** owns plan tier, limits, users, scans, and API keys
- **User** belongs to one organization and carries a role (`admin`, `analyst`, `viewer`)
- **Scan** stores target metadata, verdict, risk score, timestamps, and raw result payload
- **APIKey** belongs to a user and organization, supports revocation, and tracks last usage

### Authentication Model

GhostPhish supports two access patterns:

1. **Web Sessions** via Flask-Login
   - `/login`, `/register`, `/logout`, `/profile`
   - Ideal for human analysts and admin workflows

2. **API Access** via `X-API-Key`
   - Organization-aware rate limits
   - Consistent API envelope for integrations
   - Suitable for browsers, gateways, SOAR, or SIEM ingestion

### Detection Boundary

The scanner blueprint currently returns structured mock results that match the final detection contract:

```json
{
  "risk_score": 35.0,
  "verdict": "suspicious",
  "analysis": {
    "url_analysis": {"score": 40, "flags": ["long_url", "suspicious_tld"]},
    "content_analysis": {"score": 30, "flags": ["login_form_detected"]},
    "reputation": {"score": 35, "flags": ["domain_age_low"]}
  },
  "recommendations": [
    "Avoid entering credentials",
    "Verify domain ownership"
  ],
  "scan_engines": {
    "url_heuristics": {"status": "suspicious", "details": "..."},
    "content_scanner": {"status": "clean", "details": "..."},
    "reputation_check": {"status": "warning", "details": "..."}
  }
}
```

This lets the dashboard, result page, and API clients integrate against a stable schema before the full engine lands.

---

## 🔧 Configuration

GhostPhish is configured entirely through environment variables.

| Variable | Required | Default | Description |
|---|---|---:|---|
| `FLASK_ENV` | No | `development` | Selects `development`, `production`, or `testing` config |
| `SECRET_KEY` | Yes | `change-me-in-production` | Flask session signing key |
| `JWT_SECRET_KEY` | Yes | `jwt-change-me` | JWT signing key |
| `DATABASE_URL` | Yes | `sqlite:///ghostphish_dev.db` in dev | SQLAlchemy connection string |
| `REDIS_URL` | No | `memory://` fallback | Rate-limit/backend cache storage |
| `UPLOAD_FOLDER` | No | `uploads` | Directory for uploaded screenshots and attachments |
| `DB_PASSWORD` | No | `changeme` | Compose helper value for PostgreSQL password |

### Example `.env`

```env
FLASK_ENV=development
SECRET_KEY=replace-me
JWT_SECRET_KEY=replace-me-too
DATABASE_URL=postgresql://ghostphish:changeme@db:5432/ghostphish
REDIS_URL=redis://redis:6379/0
UPLOAD_FOLDER=uploads
DB_PASSWORD=changeme
```

### Plan-Aware Rate Limiting

The API layer is already wired for rate limits based on organization plan:

- `free` → `100/hour`
- `pro` → `1000/hour`
- `enterprise` → `5000/hour`

---

## 📡 API Reference

All API responses follow the same envelope:

```json
{
  "status": "success",
  "data": {},
  "message": "Human-readable message"
}
```

### Authentication

Supply an API key in the request header:

```http
X-API-Key: your-generated-api-key
```

### `POST /api/v1/scan/url`

```bash
curl -X POST http://localhost:8000/api/v1/scan/url \
  -H "Content-Type: application/json" \
  -H "X-API-Key: YOUR_API_KEY" \
  -d '{"url":"https://secure-review.example/login"}'
```

### `POST /api/v1/scan/file`

```bash
curl -X POST http://localhost:8000/api/v1/scan/file \
  -H "X-API-Key: YOUR_API_KEY" \
  -F "file=@invoice.html"
```

### `POST /api/v1/scan/text`

```bash
curl -X POST http://localhost:8000/api/v1/scan/text \
  -H "Content-Type: application/json" \
  -H "X-API-Key: YOUR_API_KEY" \
  -d '{"text":"Reset your password at https://verify-secure.example now"}'
```

### `GET /api/v1/scans`

```bash
curl "http://localhost:8000/api/v1/scans?page=1&per_page=10&verdict=suspicious" \
  -H "X-API-Key: YOUR_API_KEY"
```

### `GET /api/v1/scans/<id>`

```bash
curl http://localhost:8000/api/v1/scans/1 \
  -H "X-API-Key: YOUR_API_KEY"
```

### `GET /api/v1/user/me`

```bash
curl http://localhost:8000/api/v1/user/me \
  -H "X-API-Key: YOUR_API_KEY"
```

### Current API Surface

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/scan/url` | Scan a single URL |
| `POST` | `/api/v1/scan/file` | Scan an uploaded file |
| `POST` | `/api/v1/scan/text` | Parse and scan text content |
| `GET` | `/api/v1/scans` | List scans with pagination/filtering |
| `GET` | `/api/v1/scans/<id>` | Retrieve a single scan |
| `GET` | `/api/v1/user/me` | Return current API user profile |
| `GET` | `/api/v1/users` | List organization users (admin only) |

---

## 🖥️ Web Experience

The refactored UI ships with a complete analyst workflow:

- Login and registration pages
- Dashboard with stats, recent scans, and risk distribution
- Dedicated URL, screenshot, and attachment scan screens
- Scan result view with risk gauge and structured breakdowns
- History page with filtering and pagination
- Analytics page with placeholder chart scaffolding
- Settings page for organization metadata, API keys, and team management

### User Roles

| Role | Capabilities |
|---|---|
| `admin` | Manage organization settings, users, API keys, and scans |
| `analyst` | Run scans, review history, view analytics, update personal profile |
| `viewer` | Read-only visibility into dashboard and scan results |

---

## 🗂️ Project Structure

```text
GhostPhish2.0/
├── app/
│   ├── __init__.py
│   ├── config.py
│   ├── extensions.py
│   ├── api/
│   ├── auth/
│   ├── dashboard/
│   ├── models/
│   ├── scanner/
│   ├── static/
│   │   ├── css/style.css
│   │   ├── js/app.js
│   │   └── img/ghostphish_logo.png
│   └── templates/
├── extension/
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── wsgi.py
└── README.md
```

---

## 🧪 Development Workflow

### Run with SQLite for fast local iteration

```bash
export FLASK_ENV=development
export DATABASE_URL=sqlite:///ghostphish_dev.db
python wsgi.py
```

### Generate migrations after model updates

```bash
flask --app wsgi:app db migrate -m "describe schema change"
flask --app wsgi:app db upgrade
```

### Production launch example

```bash
gunicorn --bind 0.0.0.0:8000 --workers 4 wsgi:app
```

---

## 🔐 Security Design Notes

GhostPhish 2.0 addresses several weaknesses common in early prototypes:

- No hardcoded API secrets in source files
- Environment-driven configuration for secrets and infrastructure
- Persistent audit trail for scan records
- Revocable API keys with usage tracking
- Organization-scoped data ownership
- Role-aware administrative controls
- Structured boundary for future background jobs and detection workers

### Recommended next hardening steps

- Move file uploads to object storage with signed URLs
- Add CSRF protection for HTML forms
- Add email verification and password reset workflows
- Introduce background task execution for longer scans
- Add signed webhook delivery and audit logs
- Enforce secure cookies and HSTS in production

---

## 🛣️ Roadmap

- [ ] Full custom detection engine implementation
- [ ] Bulk URL scanning (up to 50 targets/request)
- [ ] Webhook integrations for incident workflows
- [ ] SIEM integration (Splunk, Elastic)
- [ ] Email gateway scanning
- [ ] Custom YARA rules
- [ ] SSO / SAML support
- [ ] Automated phishing campaign simulation
- [ ] Asynchronous scan pipeline with Celery or RQ
- [ ] CSV/JSON export for scan history

---

## 🤝 Contributing

Contributions are welcome. For a clean review process:

1. Fork the repository
2. Create a focused branch for your feature or fix
3. Keep PRs scoped to one concern where possible
4. Include migration files when changing the schema
5. Document new configuration variables in `README.md` and `.env.example`
6. Add or update tests for changed behavior

If you are extending the detection engine, keep the result payload schema stable so both the dashboard and API clients remain compatible.

---

## 📄 License

MIT License.

---

## 💡 Product Positioning

GhostPhish is not positioned as a thin proxy to third-party scanning services. It is being built as a **self-owned enterprise anti-phishing platform** with:

- tenant-aware SaaS architecture
- first-party detection logic
- analyst-centric workflows
- extensible APIs and browser integrations
- deployment flexibility for security-conscious teams

That architectural direction is now reflected in the project structure contained in this repository.
