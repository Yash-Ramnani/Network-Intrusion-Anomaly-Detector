# -Network-Intrusion-Anomaly-Detector
# Network Intrusion & Anomaly Detector

An internship-level AI security operations application for analyzing network traffic CSV files, detecting attacks, storing findings in SQLite, and sending SMTP alerts for high-severity detections.

## Features

- Flask REST API with SQLite persistence
- Secure administrator login
- CSV upload, validation, preview, cleaning, encoding, and normalization
- Synthetic labeled network traffic generator
- Keras Sequential training with a scikit-learn fallback for unsupported Python runtimes
- Binary and represented-class multiclass detection
- Real accuracy, precision, recall, F1, confusion matrix, and training history
- Severity assignment, duplicate-alert prevention, and SMTP notification logs
- React/Vite/Tailwind-style dark SOC dashboard with Recharts
- Alert filtering, CSV export with formula-injection protection, and model management

## Project Structure

```text
network-intrusion-detector/
├── backend/
│   ├── app/
│   │   ├── database.py
│   │   ├── preprocessing.py
│   │   ├── model_service.py
│   │   ├── services.py
│   │   └── main.py
│   ├── uploads/
│   ├── trained_models/
│   ├── reports/
│   ├── tests/
│   ├── requirements.txt
│   └── run.py
├── frontend/
│   ├── src/
│   │   ├── main.jsx
│   │   └── styles.css
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
├── datasets/README.md
├── documentation/
├── .env.example
├── .gitignore
└── README.md
```

## Installation

Python 3.11 or 3.12 is recommended for TensorFlow support. The included fallback keeps the application usable on unsupported runtimes such as Python 3.14.

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python run.py
```

In another terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`.

## Environment Configuration

Copy `.env.example` to `.env` and configure:

```text
SECRET_KEY=
ADMIN_USERNAME=
ADMIN_PASSWORD=
SMTP_HOST=
SMTP_PORT=
SMTP_EMAIL=
SMTP_PASSWORD=
ADMIN_EMAIL=
MAX_UPLOAD_MB=
ALERT_THRESHOLD=
```

SMTP credentials are read only by the backend. Never put them in frontend code or commit `.env`.

## Complete Workflow

1. Start Flask and Vite.
2. Sign in with `ADMIN_USERNAME` and `ADMIN_PASSWORD` (defaults: `admin` / `admin`; change in `.env`).
3. Open Datasets and generate or upload a CSV.
4. Select the dataset and train the model.
5. Upload detection traffic with feature columns matching the trained dataset.
6. Review detections, dashboard charts, and alerts.
7. Export a CSV or send an SMTP test email from Model Management.

A target label may use `label`, `attack`, `class`, `target`, `category`, or `type`. Binary values should represent normal/benign traffic alongside attack traffic.

## API

| Method | Endpoint |
|---|---|
| POST | `/api/auth/login` |
| POST | `/api/dataset/upload` |
| POST | `/api/dataset/synthetic` |
| GET | `/api/dataset/info` |
| POST | `/api/model/train` |
| GET | `/api/model/status` |
| GET | `/api/model/metrics` |
| POST | `/api/detection/analyze` |
| GET | `/api/detection/results` |
| GET | `/api/detection/alerts` |
| GET | `/api/dashboard/stats` |
| GET | `/api/dashboard/charts` |
| POST | `/api/alerts/test-email` |
| GET | `/api/alerts/email-status` |
| GET | `/api/reports/export` |

## Testing

```powershell
cd backend
python -m unittest discover -s tests -v
```

Frontend build:

```powershell
cd frontend
npm run build
```

## Dataset Guidance

CIC-IDS2017 and UNSW-NB15 CSV exports are supported when a target label column is identified and all useful feature types are consistent. Real datasets may require class harmonization and additional schema handling. The synthetic dataset is only for development and testing.

## Limitations

- SMTP delivery requires real credentials and network access.
- The application is an educational SOC prototype, not a replacement for production IDS controls.
- TensorFlow must be installed separately on a supported Python runtime.
- Authentication is intentionally local and session-based for an internship deployment; a production deployment should use a hardened identity provider and HTTPS.
- Model quality depends entirely on real data, feature consistency, and label quality.

See `documentation/` for neural network, preprocessing, evaluation, and alert details.