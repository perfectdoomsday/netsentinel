# NetSentinel — Network Intrusion Detection & Traffic Analytics

NetSentinel is a full-stack Python application for inspecting network-flow datasets, training a supervised intrusion-detection classifier, scanning new flow records, and reviewing saved detection results. It uses Streamlit for the operator workspace, FastAPI for a separately deployable backend, and SQLAlchemy/PostgreSQL for durable application records.

> **Application assumption:** The master brief contained placeholders for the application name and purpose. This implementation uses the most recent project direction in the conversation: an Intelligent Network Intrusion Detection System. The chosen application name is **NetSentinel**.

## 1. Features

- **Authentication:** account registration, sign-in, JWT access tokens, Argon2id password hashing, profile updates, and account deactivation checks.
- **RBAC:** backend-enforced `Admin`, `User`, and `Viewer` roles. Public registration always creates a `User`; it cannot grant an administrator role.
- **Overview dashboard:** database-backed scan, traffic, benign/malicious, dataset and model KPIs; class distribution; recent runs.
- **Dataset management:** bounded CSV, XLSX, XLS and JSON upload; schema/profile inspection; numeric-column discovery; null/duplicate counts; preview; filtering, sorting and record deletion.
- **PCAP ingestion:** local retention of PCAP/PCAPNG/`.pcap_ISCX` captures, CICFlowMeter extraction, flow CSV download, chunked scanning and capture ownership.
- **Model training:** supervised Random Forest training from a user-supplied labelled dataset, train/test split, weighted precision/recall/F1, per-class metrics and feature importance.
- **Traffic scanning:** score an uploaded flow dataset with an owned/authorized model; save flow counts, predicted class distribution, mean confidence, duration and a small prediction preview.
- **History and reports:** historical runs, run detail, prediction preview and downloadable CSV summary.
- **Administration:** user role/activation management and audit log inspection.
- **Operations:** API liveness/readiness endpoints, structured JSON logs, request IDs, CORS allowlist, bounded uploads, and a per-process request rate limit.
- **Delivery:** Alembic migration, pytest suite, Ruff checks, GitHub Actions CI and Render Blueprint configuration.

## 2. Technology stack

| Layer | Technology |
|---|---|
| Frontend | Streamlit |
| API | FastAPI, Uvicorn |
| Validation | Pydantic v2 |
| Persistence | PostgreSQL; SQLite for local development/tests |
| ORM and migrations | SQLAlchemy 2, Alembic |
| ML | pandas, NumPy, scikit-learn RandomForestClassifier |
| Authentication | JWT (PyJWT), Argon2id (argon2-cffi) |
| Testing | pytest, FastAPI TestClient, HTTPX |
| Quality | Ruff, compileall |
| Deployment | Render, Docker, GitHub Actions |

Celery and Redis are intentionally not included in this first release. Uploads are limited by file size and row count, and training/scanning run synchronously for these bounded workloads. For larger datasets, long jobs, or multi-instance task execution, move training/scanning to a Celery worker with Redis and a persisted job table/status API before increasing the limits.

## 3. Architecture

```mermaid
flowchart LR
    U[Analyst / Admin] --> UI[Streamlit Frontend]
    UI -->|HTTPS + JWT| API[FastAPI API v1]
    API --> AUTH[Authentication + RBAC]
    API --> SVC[Service Layer]
    SVC --> ML[Training / Prediction Pipeline]
    SVC --> REPO[Repository Layer]
    REPO --> ORM[SQLAlchemy]
    ORM --> DB[(PostgreSQL)]
    API --> LOG[Structured Logs + Audit Trail]
    GH[GitHub Actions] --> CI[Lint + Tests]
    CI --> RH[Render Deploy Hooks]
    RH --> API
    RH --> UI
```

The Streamlit frontend does not connect directly to PostgreSQL. All sensitive operations, ownership checks and role authorization are performed by FastAPI. Business logic is in service modules rather than route handlers.

## 4. Project structure

```text
netsentinel/
├── backend/
│   ├── app/
│   │   ├── api/v1/             # auth, dashboard, datasets, models, detections, admin
│   │   ├── core/               # config, database, security, dependencies, logging, rate limit
│   │   ├── models/             # SQLAlchemy models
│   │   ├── repositories/       # persistence access
│   │   ├── schemas/            # Pydantic request/response models
│   │   ├── services/           # data profiling, ML, bootstrap admin
│   │   ├── utils/              # administrator CLI
│   │   └── main.py             # FastAPI application
│   ├── alembic/                # migration environment + initial schema revision
│   └── tests/                  # authentication, RBAC, ML workflow tests
├── frontend/
│   ├── app.py                  # Streamlit entry point and session routing
│   ├── pages/                  # dashboard, IDS, data, history, settings, admin
│   ├── services/api.py         # API client
│   ├── components/             # shared layout components
│   └── assets/style.css
├── .github/workflows/ci.yml
├── .env.example
├── .gitignore
├── alembic.ini
├── Dockerfile
├── pyproject.toml
├── render.yaml
├── requirements.txt
└── README.md
```

## 5. Detection and model assumptions

NetSentinel is a supervised network-flow classifier, not a packet-capture engine or an inline network firewall.

1. Provide a labelled dataset in CSV or Excel format.
2. Enter the target/label column name (common examples include `Label`, `label`, `class`, `attack`, or `outcome`).
3. The pipeline selects columns that contain numeric values, excludes the target column, imputes missing numeric values, scales features, and fits a class-weighted Random Forest classifier.
4. The dataset is split into training and holdout test sets. The saved metrics describe the holdout split; they are not a guarantee of production detection accuracy.
5. Upload a new flow dataset to scan. Columns are aligned to the trained feature list; missing feature columns are imputed and unrecognized extra columns are ignored.
6. Labels named `BENIGN`, `normal`, `normal traffic`, `benign traffic`, `clean`, `0`, `false`, or `safe` are treated as benign. Other predicted labels are counted as malicious. Adjust `BENIGN_LABELS` in `backend/app/services/intrusion.py` for your dataset's label convention.

**Important ML limitation:** Categorical-only features are not encoded in this release. Use a flow dataset with numeric features. Validate the classifier against a representative, time-separated or environment-separated test set before using results in a production SOC workflow. This application does not block traffic or replace IDS appliances, SIEM correlation, analyst review, or incident response.

## 6. Data retention and storage

- Raw uploaded CSV/Excel/JSON files are parsed in memory and **not retained**. PCAP captures and derived flow CSVs are retained on the API host under `DATA_DIR` until the owner deletes them.
- PostgreSQL stores dataset metadata (filename, format, size, SHA-256, columns, row count, null and duplicate counts), model artifacts generated by this application, model metrics, scan summaries, up to 50 prediction-preview rows per run, users and audit records.
- Model artifacts are binary objects stored in PostgreSQL. Only artifacts generated by the application are deserialized; uploaded files are never unpickled.
- The default upload limit is 20 MB and the default row limit is 100,000. Change `MAX_UPLOAD_MB` and `MAX_DATASET_ROWS` deliberately after load testing.
- For large datasets, use private object storage (S3-compatible storage or another managed object store), encrypt objects at rest, set retention/lifecycle policies, and store object keys rather than large blobs in the database.
- Use managed PostgreSQL backups and periodically test restoration. Back up database and object storage together if object storage is added.

## 7. Prerequisites

- Python 3.12 or newer (the pinned CICFlowMeter dependency requires Python 3.12+; Render is configured for Python 3.12.16).
- Git.
- PostgreSQL for production. SQLite is sufficient for local experimentation.
- A GitHub account for CI/CD and a Render account for deployment.

## 8. Local installation

### Windows PowerShell

```powershell
cd netsentinel
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

If PowerShell blocks activation, use Command Prompt with `.venv\Scripts\activate.bat`, or configure an appropriate execution policy for your user account.

### macOS / Linux

```bash
cd netsentinel
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env`. At minimum, replace `JWT_SECRET_KEY` with a unique random value of at least 32 characters. A convenient way to generate one is:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

For local SQLite development, the example `DATABASE_URL=sqlite:///./netsentinel.db` is sufficient. Do not commit `.env`.

### Environment variables

| Variable | Used by | Purpose / default |
|---|---|---|
| `APP_ENV` | API | `development` locally; set to `production` on Render. |
| `APP_NAME` | API | Application title shown in OpenAPI; default `NetSentinel`. |
| `LOG_LEVEL` | API | Structured log threshold; default `INFO`. |
| `DATABASE_URL` | API, Alembic | SQLite locally or Render PostgreSQL URL in production. |
| `JWT_SECRET_KEY` | API | High-entropy signing key; use a unique value of at least 32 characters. |
| `JWT_ALGORITHM` | API | Token algorithm; default `HS256`. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | API | JWT lifetime; default `60`, allowed range 5–1440. |
| `CORS_ORIGINS` | API | Comma-separated allowed browser origins. |
| `MAX_UPLOAD_MB` | API | Maximum in-memory upload size; default `20`. |
| `MAX_DATASET_ROWS` | API | Maximum parsed rows for tabular uploads; default `100000`. |
| `DATA_DIR` | API | Local PCAP storage root; default `.data`. |
| `MAX_PCAP_UPLOAD_MB` | API | Maximum capture size; default `512` MB. |
| `MAX_PCAP_FLOWS` | API | Maximum extracted flows; default `2000000`. |
| `PCAP_PROCESSING_TIMEOUT_SECONDS` | API | Extraction timeout; default `1800`. |
| `PCAP_SCAN_CHUNK_ROWS` | API | Rows per detection chunk; default `20000`. |
| `CICFLOWMETER_BIN` | API | CICFlowMeter executable name/path. |
| `BOOTSTRAP_ADMIN_EMAIL` | API | Optional one-time bootstrap administrator email. |
| `BOOTSTRAP_ADMIN_PASSWORD` | API | Optional one-time bootstrap password (12+ characters); remove after creation. |
| `API_BASE_URL` | Streamlit | FastAPI base URL; defaults to `http://localhost:8000`. |
| `API_TIMEOUT_SECONDS` | Streamlit | HTTP request timeout; default `90` seconds. |

## 9. Database initialization and migrations

With the virtual environment active and `.env` configured, run from the repository root:

```bash
alembic upgrade head
```

Check the current migration revision:

```bash
alembic current
```

Create a new migration after changing SQLAlchemy models:

```bash
alembic revision --autogenerate -m "describe schema change"
alembic upgrade head
```

Review generated migrations before applying them to production. Do not edit an already-applied production migration; create a new revision.

### Create the first administrator

After migrations, create an administrator interactively:

```bash
python -m backend.app.utils.create_admin --email admin@example.com --name "NetSentinel Admin"
```

The password is entered through a hidden terminal prompt. Public registration always creates a `User`, never an `Admin`.

Alternatively, set both `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD` temporarily before the API's first startup. The password must be at least 12 characters. Once the account is created, remove both variables. The interactive CLI is preferable for production.

## 10. Start the backend and frontend

Open two terminals in the repository root. Activate the virtual environment in both.

**Terminal 1 — FastAPI:**

```bash
uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

- Swagger UI: http://127.0.0.1:8000/docs
- ReDoc: http://127.0.0.1:8000/redoc
- Liveness: http://127.0.0.1:8000/health/live
- Readiness (includes database connection): http://127.0.0.1:8000/health/ready

**Terminal 2 — Streamlit:**

```bash
python -m streamlit run frontend/app.py
```

Open http://localhost:8501. The frontend defaults to `http://localhost:8000`. To change it, set `API_BASE_URL` in the frontend environment. For example:

```bash
API_BASE_URL=http://localhost:8000 streamlit run frontend/app.py
```

On Windows PowerShell:

```powershell
$env:API_BASE_URL = "http://localhost:8000"
streamlit run frontend/app.py
```

Register a normal account, sign in, upload a labelled dataset in **Intrusion Detection → Train model**, then scan a separate dataset in **Scan traffic**. To test a known dataset, keep a holdout file separate from the training file to avoid measuring performance on the training rows.

## 11. API reference

All application endpoints are versioned under `/api/v1`.

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| POST | `/auth/register` | Public | Create a User account |
| POST | `/auth/login` | Public | Obtain JWT access token |
| GET/PATCH | `/auth/me` | Authenticated | Read/update current profile |
| GET | `/dashboard/summary` | Authenticated | Account dashboard metrics |
| POST | `/datasets/inspect` | Admin, User | Upload, profile and save dataset metadata |
| GET | `/datasets` | Authenticated | List own datasets (Admin can list all) |
| DELETE | `/datasets/{id}` | Admin, owner User | Delete dataset metadata |
| POST | `/models/train` | Admin, User | Train and register an ML model |
| GET | `/models` | Authenticated | List own models (Admin can list all) |
| PATCH | `/models/{id}/activate` | Admin, owner User | Activate model |
| POST | `/detections/scan` | Admin, User | Scan tabular traffic with an authorized model |
| POST | `/pcap/process` | Admin, User | Store a PCAP locally and extract flow CSV |
| GET | `/pcap` | Authenticated | List owned captures (Admin can list all) |
| GET | `/pcap/{id}/flows` | Authenticated | Download extracted flow CSV |
| POST | `/pcap/{id}/scan` | Admin, User | Scan extracted PCAP flows in chunks |
| DELETE | `/pcap/{id}` | Admin, owner User | Delete the original capture and derived flow CSV |
| GET | `/detections` | Authenticated | List detection history |
| GET | `/detections/{id}` | Authenticated | View detection details |
| GET | `/detections/export/csv` | Authenticated | Export detection history |
| GET/PATCH | `/admin/users` and `/admin/users/{id}` | Admin | Manage user roles/status |
| GET | `/admin/audit-logs` | Admin | View audit trail |

Use the Swagger UI to explore request/response schemas. Authenticated requests use `Authorization: Bearer <access_token>`.

## 12. Tests and code quality

Install development/test tools once:

```bash
pip install -r requirements-dev.txt
```

Run the full suite:

```bash
pytest
```

Run linting:

```bash
ruff check backend frontend
```

Compile all Python modules:

```bash
python -m compileall -q backend frontend
```

The test suite covers password hashing, registration/login, duplicate registration, authenticated profile access, role enforcement and an end-to-end model train/scan service workflow using a generated test fixture. The generated test fixture is used only for tests; production inference always uses user-uploaded datasets.

## 13. GitHub setup

```bash
git init
git add .
git commit -m "Initial NetSentinel implementation"
git branch -M main
git remote add origin https://github.com/<your-account>/netsentinel.git
git push -u origin main
```

The workflow at `.github/workflows/ci.yml` installs `requirements.txt` and `requirements-dev.txt`, runs Ruff, compiles modules and executes pytest on pushes and pull requests. Render's `checksPass` auto-deploy setting uses those GitHub check results as the deployment gate; no deploy-hook secrets are needed.

For CI-gated Render deployment, the Blueprint sets `autoDeployTrigger: checksPass` on both web services. Render waits for GitHub Actions checks to complete successfully before deploying; a failed check prevents the automatic deploy. Pull requests run quality and tests but do not deploy the linked production services.

## 14. Render deployment

The repository includes `render.yaml` for two web services and a managed PostgreSQL database. The Blueprint uses a 1 CPU / 2 GB API service (`1c-2g`), a 0.5 CPU / 512 MB Streamlit service (`0.5c-512mb`), and a 0.5 CPU / 1 GB managed PostgreSQL instance (`0.5c-1g`, 15 GB disk). These are paid plans, not a free-tier deployment. Render plan IDs, regional availability and pricing can change; review the current Render dashboard and pricing before provisioning. Do not assume managed PostgreSQL, persistent storage, or always-on web services are available for free.

### Blueprint procedure

1. Push this repository to GitHub.
2. In Render, choose **New → Blueprint** and connect the repository.
3. Review the proposed services: `netsentinel-api`, `netsentinel-ui`, and `netsentinel-db`.
4. Confirm the region and plans. The Blueprint currently uses `singapore`; change it consistently if another region is preferred. Current Render plan IDs are used rather than older Starter/Basic aliases.
5. Apply the Blueprint and wait for the database and services to provision.
6. Confirm the API service has a `DATABASE_URL` linked to the managed PostgreSQL database and a generated `JWT_SECRET_KEY`.
7. Set the API `CORS_ORIGINS` to the exact public Streamlit service origin (for example, `https://netsentinel-ui.onrender.com`).
8. Set `APP_ENV=production`, verify `JWT_SECRET_KEY` is unique and at least 32 characters, and keep `LOG_LEVEL=INFO`.
9. The API pre-deploy command runs `alembic upgrade head`. Verify `/health/ready` returns `ready` and `database: connected`.
10. Create the first administrator by running the one-off command in a Render Shell after deployment (or temporarily configure the bootstrap credentials, restart once, and remove them):

    ```bash
    python -m backend.app.utils.create_admin --email admin@yourdomain.com --name "NetSentinel Admin"
    ```

11. In the frontend service, confirm `API_BASE_URL` references the API service host. The frontend automatically adds `https://` when the Render `host` value has no scheme.
12. Verify a successful GitHub Actions CI run triggers both Render deployments through the `checksPass` setting.
13. Open the Streamlit service URL, sign in as the initial Admin, then create regular user accounts.

### Manual Render configuration

If you do not use the Blueprint, create:

**PostgreSQL:** create a managed Render PostgreSQL database. Copy its internal connection string into the API's `DATABASE_URL`.

**FastAPI web service:**

- Runtime: Python
- Build command: `pip install -r requirements.txt`
- Pre-deploy command: `alembic upgrade head`
- Start command: `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT`
- Health check path: `/health/ready`
- Environment variables: `APP_ENV=production`, `DATABASE_URL`, `JWT_SECRET_KEY`, `CORS_ORIGINS`, `MAX_UPLOAD_MB`, `MAX_DATASET_ROWS`.

**Streamlit web service:**

- Runtime: Python
- Build command: `pip install -r requirements.txt`
- Start command: `streamlit run frontend/app.py --server.address 0.0.0.0 --server.port $PORT --server.headless true`
- Environment variable: `API_BASE_URL=https://<your-api-service>.onrender.com`.

The API's CORS allowlist must include the exact Streamlit origin. Streamlit makes API requests from its server process, but a precise origin policy is maintained for any browser-facing integrations added later.

### Render storage considerations

The app does not depend on local filesystem persistence for user uploads or reports. PostgreSQL stores metadata, model bytes and scan summaries. Render service filesystems are not treated as durable user storage. If raw source uploads are retained in a later version, add private object storage and set an explicit retention policy.

## 15. Docker (optional local API run)

Build the image from the repository root:

```bash
docker build -t netsentinel-api .
```

For PostgreSQL, set `DATABASE_URL` in `.env` to the database connection string. For SQLite inside Docker, set `DATABASE_URL=sqlite:////app/data/netsentinel.db` and mount a named volume so the database survives container replacement.

```bash
docker volume create netsentinel-data
docker run --rm --env-file .env -v netsentinel-data:/app/data netsentinel-api alembic upgrade head
docker run --rm -p 8000:8000 --env-file .env -v netsentinel-data:/app/data netsentinel-api
```

The included Dockerfile runs the API. Render runs Streamlit as a separate Python web service using the same requirements file.

## 16. Security considerations and production hardening

- Use TLS for all public traffic; never expose PostgreSQL publicly unless explicitly needed and protected.
- Keep `.env`, deployment secrets and private datasets out of source control. Rotate `JWT_SECRET_KEY` when compromise is suspected (existing tokens then become invalid).
- Use a unique, high-entropy JWT secret in production. JWT access tokens expire after 60 minutes by default.
- Argon2id is used for password hashing. Passwords are never logged or returned by the API.
- Backend authorization checks enforce role and ownership. Hiding a Streamlit control is not relied upon for security.
- Upload files are size/row/column bounded and are parsed rather than executed. Do not accept serialized model files from users.
- Audit logs capture account/model/detection actions, not uploaded packet contents or secrets.
- The current rate limiter is in-memory and per API process. For multiple API instances, replace it with a shared Redis-backed limiter or an edge/API gateway limit.
- Configure managed PostgreSQL backups, restore tests, retention and least-privilege service credentials.
- Restrict administrator access, monitor audit logs, and periodically review user roles.
- Consider adding MFA, email verification, password reset, token revocation, secrets management, dependency scanning, and SIEM log forwarding before handling sensitive enterprise telemetry.

## 17. Troubleshooting

| Symptom | Likely cause / resolution |
|---|---|
| Streamlit says it cannot reach the API | Start FastAPI, verify `API_BASE_URL`, and check the API health endpoints. |
| `relation does not exist` / missing table | Run `alembic upgrade head` against the same `DATABASE_URL` used by the API. |
| Invalid or expired access token | Sign out and sign in again; check server clock and `JWT_SECRET_KEY` consistency across API instances. |
| 403 Forbidden | The account role does not permit the action. Ask an Admin to change the role. |
| 413 upload too large | Reduce the file size or deliberately adjust `MAX_UPLOAD_MB` after load testing. |
| Too many rows | Reduce the dataset or adjust `MAX_DATASET_ROWS` after performance testing. |
| No numeric feature columns | The classifier requires numeric traffic-flow fields; encode/correct the dataset before upload. |
| Label column not found | Enter the exact column name, including capitalization and spacing. |
| Model sees no usable features | Ensure the scan file has values in at least one trained feature column. Missing trained columns are imputed, but entirely empty matrices are rejected. |
| Poor detection score | Check class imbalance, label quality, duplicate rows and train/test leakage; validate on a separate capture period/environment. |
| Render API readiness fails | Check the `DATABASE_URL`, PostgreSQL status, migration logs and API environment variables. |
| Render frontend calls wrong service | Set `API_BASE_URL` to the API service's public HTTPS host. |
| Browser CORS errors | Add the exact Streamlit origin to API `CORS_ORIGINS` and redeploy the API. |

## 18. Known limitations

- This is flow-dataset analysis, not live packet capture, inline blocking, endpoint telemetry or a SIEM integration.
- ML operations are synchronous and bounded; Celery/Redis task orchestration is not included.
- Raw upload files are not retained; only metadata, model artifacts, summaries and a limited result preview are persisted.
- Numeric feature columns are supported; categorical encoding and feature-store pipelines are not included.
- Model quality depends on the source dataset, class balance and validation strategy.
- JWT revocation/refresh, MFA, password reset and email verification are not included.
- The in-memory rate limiter is not shared across workers/instances.
- Render deployments are gated by GitHub CI checks through the Blueprint `checksPass` setting.

---

**Local quick start:** `pip install -r requirements.txt` → copy `.env.example` to `.env` → `alembic upgrade head` → `uvicorn backend.app.main:app --reload` → in another terminal `streamlit run frontend/app.py`.


## PCAP capture ingestion (local storage)

NetSentinel supports `.pcap`, `.pcapng`, and CIC-IDS-style `.pcap_ISCX` captures. The API streams each upload to a server-controlled local directory, validates PCAP/PCAPNG magic bytes, calculates SHA-256, and invokes Python CICFlowMeter to generate a flow CSV. The project pins `cicflowmeter>=0.5.0,<0.6.0`; its documented command is:

```bash
cicflowmeter -f input.pcap -c output.csv
```

The default data layout is:

```text
.data/
├── raw/<owner_id>/<capture_uuid>.pcap
└── processed/<owner_id>/<capture_uuid>.flows.csv
```

### PCAP settings

- `DATA_DIR`: local storage root, default `.data`.
- `MAX_PCAP_UPLOAD_MB`: max individual capture size, default 512 MB.
- `MAX_PCAP_FLOWS`: max extracted flow records, default 2,000,000.
- `PCAP_PROCESSING_TIMEOUT_SECONDS`: extraction timeout, default 1,800 seconds.
- `PCAP_SCAN_CHUNK_ROWS`: scan chunk size, default 20,000.
- `CICFLOWMETER_BIN`: extractor executable name/path, default `cicflowmeter`.

Extraction executes in a worker thread. PCAP scanning reads the generated CSV in chunks. The request is still synchronous and the Streamlit client uses a longer timeout. For heavy multi-user use, move extraction and scanning to a persistent background job queue.

### Labels and model compatibility

A PCAP does **not** contain supervised-learning labels. NetSentinel does not infer ground-truth labels from filenames such as `Friday-WorkingHours-Afternoon-PortScan`; a single capture can contain both benign and attack flows. Train with a separately labelled flow dataset. Then scan captures only with a model trained on compatible flow features.

The PCAP scan path normalizes common CICFlowMeter snake_case aliases to CIC-IDS-style display names and requires at least 80% of training feature names to match. This is a guardrail, not proof of equivalent feature semantics. Check extractor version, units, flow directions, and feature definitions against the labelled data. Prefer day/time-separated validation to reduce leakage across similar flows.

### Retention and deployment

Raw captures and derived flow CSVs are retained locally under `DATA_DIR` until the owner or an Admin deletes them. PostgreSQL stores metadata, ownership, paths, hashes, feature columns and detection links, not raw packet bytes. Keep `.data/`, `*.pcap`, `*.pcapng`, `*.pcap_ISCX`, and `*.flows.csv` out of Git. Network captures may contain sensitive IP addresses and application metadata; set access and retention policies.

The Render Blueprint attaches a 20 GB persistent disk at `/var/data/netsentinel` for the API service. Increase its size based on your PCAP and extracted-CSV requirements. For Docker, mount a durable volume at the configured `DATA_DIR`.
