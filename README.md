# PhishGuard — AI-Powered Phishing URL Detection System

PhishGuard is a phishing URL detection platform that analyzes website URLs using a combination of **Machine Learning and rule-based security analysis**.

It uses a trained Random Forest classifier to estimate the probability that a URL is associated with phishing, while a separate rule-based engine identifies suspicious URL characteristics.

The project includes a FastAPI backend, SQLite database, trained ML model, and React dashboard.

---

## Features

- **URL scanning:** Submit a website URL for phishing analysis.
- **Machine Learning detection:** Uses a trained Random Forest classifier.
- **Phishing probability:** Displays the model's estimated phishing probability.
- **Rule-based analysis:** Calculates a separate risk score from URL characteristics.
- **Hybrid detection:** Combines ML predictions with rule-based analysis.
- **Scan history:** Stores and retrieves previous URL scans.
- **Dashboard statistics:** Displays total scans, suspicious scans, and risk-level statistics.
- **ML prediction persistence:** Saves ML results in the SQLite database.
- **API documentation:** Interactive API documentation through Swagger UI.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, FastAPI |
| Machine Learning | Scikit-learn, Random Forest |
| ML artifact | Joblib |
| Data processing | NumPy, Pandas |
| Database | SQLite |
| ORM | SQLAlchemy |
| Database migrations | Alembic |
| Frontend | React 19, TypeScript |
| Frontend tooling | Vite |
| Styling | CSS |

---

## Project Structure

```text
phishguard/
│
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── database/
│   │   ├── ml/
│   │   ├── schemas/
│   │   ├── config.py
│   │   └── main.py
│   │
│   ├── artifacts/
│   │   ├── models/
│   │   │   └── phishguard_model.joblib
│   │   └── evaluation/
│   │
│   ├── data/
│   │   ├── raw/
│   │   └── processed/
│   │
│   ├── migrations/
│   │   └── versions/
│   │
│   ├── tests/
│   ├── backups/
│   ├── requirements.txt
│   ├── alembic.ini
│   └── phishguard.db
│
├── frontend/
│   ├── src/
│   │   ├── assets/
│   │   ├── services/
│   │   ├── App.tsx
│   │   ├── App.css
│   │   ├── index.css
│   │   └── main.tsx
│   │
│   ├── package.json
│   └── vite.config.ts
│
└── README.md
```

*Note: `phishguard.db` is generated locally when the database migrations are run. The database file is not required to be committed to Git.*

---

# Installation and Setup

## 1. Prerequisites

Install the following software:

- Python 3.11 or a compatible newer version supported by the dependencies.
- Node.js and npm.
- Git.
- PowerShell.
- A code editor such as Visual Studio Code.

Verify the installations:

```powershell
python --version
node --version
npm --version
git --version
```

## 2. Clone the repository

```powershell
git clone https://github.com/abhishek2006-create/phishguard.git
```

Navigate into the project:

```powershell
cd phishguard
```

## 3. Backend setup

Open PowerShell and navigate to the backend directory:

```powershell
cd backend
```

### Create a virtual environment

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use this command for the current terminal session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then activate again:

```powershell
.\.venv\Scripts\Activate.ps1
```

### Install Python dependencies

```powershell
python -m pip install --upgrade pip
```

```powershell
pip install -r requirements.txt
```

### Initialize the database

Run the Alembic migrations:

```powershell
python -m alembic upgrade head
```

This creates the SQLite database schema, including the table for storing ML prediction results.

**Important:** Run migrations from inside the `backend` directory.

### Verify the trained ML model

The application expects this file:

```text
backend/artifacts/models/phishguard_model.joblib
```

Make sure the model artifact exists before starting the application.

If the model artifact is missing or cannot be loaded, ML predictions will be unavailable and the detection engine may use its rule-based fallback.

### Start the backend server

```powershell
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

The backend will run at:

http://127.0.0.1:8000

API documentation:

http://127.0.0.1:8000/docs

Health endpoint:

http://127.0.0.1:8000/api/health

Keep this terminal running.

---

## 4. Frontend setup

Open a **second PowerShell terminal**.

Navigate to the frontend directory:

```powershell
cd phishguard/frontend
```

If you are already inside the project root, use:

```powershell
cd frontend
```

Install the Node.js dependencies:

```powershell
npm install
```

### Configure the backend API URL (optional)

The frontend uses this default API address:

```text
http://127.0.0.1:8000/api
```

To customize it, create a `.env.local` file inside the frontend directory:

```env
VITE_API_BASE_URL=http://127.0.0.1:8000/api
```

### Start the frontend development server

```powershell
npm run dev
```

The frontend will normally run at:

http://localhost:5173

Keep this terminal running too.

---

# Running PhishGuard

Start both servers:

| Component | Address |
|---|---|
| React frontend | http://localhost:5173 |
| FastAPI backend | http://127.0.0.1:8000 |
| Swagger documentation | http://127.0.0.1:8000/docs |
| Backend health | http://127.0.0.1:8000/api/health |

Open the frontend in your browser:

http://localhost:5173

### How to scan a URL

1. Open the PhishGuard dashboard.
2. Enter a URL in the website URL input.
3. Click **Scan URL**.
4. Wait for the backend to analyze the URL.
5. Review the ML prediction and phishing probability.
6. Review the separate rule-based risk score.
7. Check the detection signals and model information.
8. View the saved result in scan history.

**Safety:** Do not open suspicious URLs during testing. PhishGuard analyzes the URL string; you do not need to visit the suspicious website.

---

# API Endpoints

The backend currently provides the following endpoints:

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | API welcome message |
| GET | `/api/health` | Backend health check |
| POST | `/api/check-url` | Analyze a URL |
| GET | `/api/history` | Retrieve scan history |
| GET | `/api/stats` | Retrieve dashboard statistics |
| POST | `/api/report` | Submit a URL report |
| GET | `/api/reports` | Retrieve submitted reports |

### Example URL scanning request

**Endpoint:**

```text
POST http://127.0.0.1:8000/api/check-url
```

**JSON request:**

```json
{
  "url": "https://www.google.com/"
}
```

The response contains information such as:

- Original and normalized URL.
- Domain.
- Rule-based risk score and risk level.
- Detection reasons.
- ML prediction.
- Phishing probability.
- Decision threshold.
- Model version.
- Detection method.
- Scan ID and timestamp.

---

# Machine Learning Model

PhishGuard uses a trained Random Forest classifier for URL-based phishing detection.

The model uses URL-only features, including:

- URL and hostname length.
- Domain structure and subdomain count.
- URL entropy and hostname entropy.
- Suspicious keywords.
- Suspicious top-level domains.
- IP address usage.
- HTTPS usage.
- Punycode and encoded characters.
- Special characters.
- Brand similarity.

The model produces an estimated phishing probability.

The prediction is compared against the saved decision threshold to determine whether the URL is classified as phishing or legitimate.

**Important:** The ML probability and rule-based risk score are separate measurements. Neither guarantees that a website is safe or malicious.

---

# Testing

## Backend tests

Navigate to the backend directory and activate the virtual environment.

Run:

```powershell
python -m pytest -q
```

## Frontend production build

Navigate to the frontend directory:

```powershell
npm run build
```

## Frontend lint

```powershell
npm run lint
```

A successful build and lint check help verify that the frontend compiles and passes the configured lint rules.

---

# Troubleshooting

### 1. Frontend cannot connect to the backend

Check that the backend is running:

```text
http://127.0.0.1:8000/api/health
```

Also verify the frontend API configuration:

```env
VITE_API_BASE_URL=http://127.0.0.1:8000/api
```

### 2. Database or migration errors

Make sure the terminal is inside the backend directory and run:

```powershell
python -m alembic current
```

If setting up a fresh database, run:

```powershell
python -m alembic upgrade head
```

Do not run the baseline migration against an existing populated database without first checking its schema and migration state.

### 3. ML model is unavailable

Check that this file exists:

```text
backend/artifacts/models/phishguard_model.joblib
```

Also make sure the backend dependencies are installed:

```powershell
pip install -r requirements.txt
```

Restart the backend after fixing the issue.

### 4. Port already in use

If port 8000 is occupied, start FastAPI on another port and update `VITE_API_BASE_URL` accordingly.

If port 5173 is occupied, Vite may offer another port. Make sure the chosen frontend origin is permitted by the backend CORS configuration.

---

# Current Project Scope

The current MVP includes:

- FastAPI backend.
- Trained Random Forest ML model.
- Hybrid rule-based and ML detection.
- SQLite database and Alembic migrations.
- React and TypeScript dashboard.
- URL scanning and result visualization.
- Scan history and dashboard statistics.
- Persistent ML prediction results.

The Chrome browser extension and expanded admin console are planned for subsequent development milestones.

---

# Security and Limitations

- Predictions are estimates and should not be treated as definitive security decisions.
- The current application is an MVP and does not yet implement authentication and authorization for its API endpoints.
- CORS restrictions are not a replacement for API authentication.
- Do not expose the current API publicly without implementing appropriate access controls, rate limiting, and additional security measures.
- The ML model requires independent evaluation on fresh URLs before production use.
- Do not visit suspicious URLs simply to test the classifier.

---

# License

This project is developed as a 5-day phishing detection project.

Check the repository for licensing information before reusing or redistributing the source code or datasets.
