# PhishGuard – AI-Powered Phishing URL Detection

PhishGuard is an AI-powered phishing URL detection system designed to identify potentially malicious websites before users interact with them.

It combines machine-learning-based URL classification, a FastAPI backend, a React + TypeScript administration dashboard, and a Chrome browser extension to help users detect suspicious links and manage domain security policies.

## Features

### 1. Machine Learning Detection
- URL-based phishing classification.
- Random Forest classification model.
- Feature extraction from URL characteristics.
- Phishing probability and configurable decision threshold.
- Risk assessment and detection explanations.
- Model prediction history.

### 2. FastAPI Backend
- REST API for URL scanning.
- URL validation and normalization.
- Machine learning and rule-based detection.
- Scan history and statistics.
- User-submitted URL reports.
- Administrator-managed domain allowlists and blocklists.
- Persistent database storage.

### 3. Chrome Browser Extension
- Chrome Manifest V3 extension.
- Automatic website navigation scanning.
- Link-click scanning.
- Suspicious URL warning page.
- Phishing probability and detection reasons.
- Return to Safety functionality.
- Administrator allow/block policy enforcement.
- Extension status indicators.

### 4. Administration Dashboard
- Overview of URL scanning activity.
- URL scanner.
- Risk assessment and detection explanations.
- Scan history.
- Statistics.
- Suspicious URL report management.
- Domain allowlist and blocklist management.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, FastAPI |
| Machine Learning | Scikit-learn |
| Model | Random Forest |
| Data Processing | Pandas, NumPy |
| Database | SQLite, SQLAlchemy |
| Frontend | React, TypeScript |
| Frontend Build Tool | Vite |
| Browser Extension | Chrome Manifest V3 |
| Testing | Pytest |
| API Server | Uvicorn |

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
│   │   └── main.py
│   │
│   ├── artifacts/
│   │   └── models/
│   │
│   ├── data/
│   │   ├── raw/
│   │   ├── processed/
│   │   └── evaluation/
│   │
│   ├── tests/
│   ├── alembic/
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   │   ├── App.tsx
│   │   ├── App.css
│   │   └── services/
│   └── package.json
│
├── extension/
│   ├── manifest.json
│   ├── background.js
│   ├── content.js
│   ├── popup.html
│   ├── popup.js
│   ├── popup.css
│   ├── warning.html
│   ├── warning.js
│   └── warning.css
│
└── README.md
```

## Prerequisites

Install the following before running the project:

- Python 3.11 or later (use a version supported by the project's dependencies).
- Node.js and npm.
- Google Chrome or another compatible Chromium browser.
- Git.

## Installation and Setup

### 1. Clone the repository

```powershell
git clone https://github.com/abhishek2006-create/phishguard.git
cd phishguard
```

### 2. Set up the backend

```powershell
cd backend
```

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

Run the backend:

```powershell
python -m uvicorn app.main:app --reload
```

Backend address:

`http://127.0.0.1:8000`

Interactive API documentation:

`http://127.0.0.1:8000/docs`

### 3. Set up the frontend

Open another PowerShell terminal:

```powershell
cd "C:\Users\abhis\Web Dev\phishguard\frontend"
```

Install dependencies:

```powershell
npm install
```

Start the development server:

```powershell
npm run dev
```

Open the frontend using the URL displayed by Vite, normally:

`http://localhost:5173`

### 4. Install the Chrome extension

1. Open Google Chrome.
2. Visit `chrome://extensions/`.
3. Enable **Developer mode**.
4. Select **Load unpacked**.
5. Select the project's `extension` folder.
6. Ensure the FastAPI backend is running.
7. Refresh the browser tabs that were already open.

The extension communicates with the local backend at:

`http://127.0.0.1:8000`

## API Endpoints

The primary API functionality includes:

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/check-url` | POST | Scan and classify a URL |
| History endpoint | GET | Retrieve previous scans |
| Statistics endpoint | GET | Retrieve scanning statistics |
| Reports endpoints | GET/POST | View and submit URL reports |
| Domain rules endpoints | GET/POST/DELETE | Manage allowlist and blocklist rules |

For the exact endpoint paths and request schemas, refer to the interactive API documentation at `/docs`.

## Machine Learning

PhishGuard uses a Random Forest classifier to identify potentially malicious URLs.

The model analyzes URL-derived features rather than executing website content.

The detection pipeline includes:

1. URL normalization and validation.
2. Feature extraction.
3. Machine learning inference.
4. Phishing probability calculation.
5. Threshold-based classification.
6. Risk explanation and result storage.

The model was trained using a prepared URL dataset derived from PhiUSIIL.

**Important:** Model evaluation metrics are based on the available evaluation dataset. They should not be interpreted as a guarantee that every phishing URL will be detected or every legitimate URL will be classified correctly.

## Testing

### Backend tests

From the backend directory:

```powershell
python -m pytest -q
```

### Frontend production build

From the frontend directory:

```powershell
npm run build
```

### Extension syntax validation

From the project root:

```powershell
node --check .\extension\background.js
node --check .\extension\content.js
node --check .\extension\warning.js
```

Validate the extension manifest:

```powershell
Get-Content .\extension\manifest.json | ConvertFrom-Json | Out-Null
```

## Security Considerations

- Only HTTP and HTTPS URLs are accepted by the URL validator.
- Invalid URLs and malformed inputs are rejected.
- Detection results are stored for administrative review.
- Domain allowlist and blocklist policies are enforced.
- The extension communicates with the backend for URL analysis.

The current development setup uses a local API server. Production deployment requires additional security configuration, authentication, rate limiting, and deployment hardening.

## Current Development Status

| Component | Status |
|---|---|
| FastAPI backend | Implemented |
| URL validation | Implemented |
| ML phishing detection | Implemented |
| Database integration | Implemented |
| React + TypeScript dashboard | Implemented |
| Chrome browser extension | Implemented |
| Warning page | Implemented |
| Scan history | Implemented |
| Domain allowlist/blocklist | Implemented |
| Docker deployment and additional security hardening | Planned |

## Future Improvements

- Docker-based deployment.
- API key authentication.
- Rate limiting and caching.
- Further model evaluation and false-positive reduction.
- Additional integration and security testing.
- Production deployment improvements.

## Project Repository

GitHub: https://github.com/abhishek2006-create/phishguard

## Disclaimer

PhishGuard is a security assistance tool intended to help identify potentially malicious URLs. Its predictions are not a guarantee of website safety. Users should exercise caution when opening unfamiliar links.