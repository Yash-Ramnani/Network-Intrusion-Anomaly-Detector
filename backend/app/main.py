import os
import uuid
import csv
import json
from pathlib import Path
from datetime import datetime
from functools import wraps

from flask import Flask, request, jsonify, session, send_file
from flask_cors import CORS
from werkzeug.utils import secure_filename
import pandas as pd

from .config import Config
from .database import init_db, get_db
from .preprocessing import prepare_training, save_preprocessor, load_preprocessor, transform_inference, clean_dataset
from .model_service import IntrusionModel
from .services import send_test_email, send_alert_email

app = Flask(__name__)
app.config.from_object(Config)
app.secret_key = Config.SECRET_KEY
CORS(app, supports_credentials=True, resources={r"/api/*": {"origins": "*"}})

for folder in (Config.UPLOAD_FOLDER, Config.MODEL_FOLDER, Config.REPORT_FOLDER):
    folder.mkdir(parents=True, exist_ok=True)
init_db()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("authenticated"):
            return error("Authentication required", 401)
        return fn(*args, **kwargs)
    return wrapper

def error(message, status=400):
    return jsonify({"success": False, "error": message}), status

def ok(data=None, **extra):
    payload = {"success": True}
    if data is not None:
        payload["data"] = data
    payload.update(extra)
    return jsonify(payload)

@app.get("/api/health")
def health():
    return ok({"status": "healthy"})

@app.post("/api/auth/login")
def login():
    body = request.get_json(silent=True) or {}
    if body.get("username") == Config.ADMIN_USERNAME and body.get("password") == Config.ADMIN_PASSWORD:
        session.clear()
        session["authenticated"] = True
        session["username"] = body["username"]
        return ok({"username": body["username"]})
    return error("Invalid username or password", 401)

@app.post("/api/auth/logout")
def logout():
    session.clear()
    return ok({"logged_out": True})

@app.get("/api/auth/status")
def auth_status():
    return ok({"authenticated": bool(session.get("authenticated")),
               "username": session.get("username")})

def generate_synthetic(rows=1000, seed=42):
    import numpy as np
    rng = np.random.default_rng(seed)
    normal = rows * 70 // 100
    labels = ["Normal"] * normal + [
        rng.choice(["DoS", "DDoS", "PortScanning", "BruteForce", "Botnet"], p=[0.25,0.25,0.20,0.20,0.10])
        for _ in range(rows - normal)
    ]
    data = []
    for i, label in enumerate(labels):
        attack = label != "Normal"
        packet_rate = rng.normal(120 if not attack else 900, 30)
        byte_count = rng.normal(800 if not attack else 6200, 250)
        port = int(rng.integers(1, 65535))
        failed_logins = int(rng.integers(0, 2) if not attack else rng.integers(2, 12))
        data.append({
            "timestamp": (datetime.utcnow()).isoformat(),
            "source_ip": f"10.0.{rng.integers(0,20)}.{rng.integers(1,255)}",
            "destination_ip": f"192.168.1.{rng.integers(1,255)}",
            "source_port": int(rng.integers(1024,65535)),
            "destination_port": port,
            "protocol": rng.choice(["TCP","UDP","ICMP"]),
            "packet_rate": max(1, round(packet_rate, 2)),
            "byte_count": max(1, round(byte_count, 2)),
            "failed_logins": failed_logins,
            "label": label,
        })
    return pd.DataFrame(data)

@app.post("/api/dataset/synthetic")
@login_required
def create_synthetic():
    body = request.get_json(silent=True) or {}
    rows = min(max(int(body.get("rows", 1000)), 100), 100000)
    df = generate_synthetic(rows)
    filename = f"synthetic_{uuid.uuid4().hex}.csv"
    path = Config.UPLOAD_FOLDER / filename
    df.to_csv(path, index=False)
    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO uploaded_datasets(filename,original_filename,file_path,file_size,row_count,column_count,synthetic) "
            "VALUES (?,?,?,?,?,?,1)",
            (filename, "synthetic_network_traffic.csv", str(path), path.stat().st_size, len(df), len(df.columns))
        )
        dataset_id = cur.lastrowid
        conn.commit()
    return ok({"id": dataset_id, "filename": filename, "rows": len(df), "columns": len(df.columns),
               "synthetic": True})

@app.post("/api/dataset/upload")
@login_required
def upload_dataset():
    if "file" not in request.files:
        return error("No file uploaded")
    file = request.files["file"]
    if not file.filename:
        return error("No selected file")
    original = secure_filename(file.filename)
    if not original.lower().endswith(".csv"):
        return error("Only CSV files are accepted")
    stored = f"{uuid.uuid4().hex}_{original}"
    path = Config.UPLOAD_FOLDER / stored
    file.save(path)
    try:
        df = pd.read_csv(path)
    except Exception as exc:
        path.unlink(missing_ok=True)
        return error("Invalid CSV file")
    if df.empty:
        path.unlink(missing_ok=True)
        return error("CSV file contains no records")
    if len(df.columns) > 500:
        path.unlink(missing_ok=True)
        return error("CSV contains too many columns")
    df = clean_dataset(df)
    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO uploaded_datasets(filename,original_filename,file_path,file_size,row_count,column_count,synthetic) "
            "VALUES (?,?,?,?,?,?,0)",
            (stored, original, str(path), path.stat().st_size, len(df), len(df.columns))
        )
        dataset_id = cur.lastrowid
        conn.commit()
    return ok({"id": dataset_id, "filename": original, "rows": len(df),
               "columns": len(df.columns), "column_names": df.columns.tolist(),
               "synthetic": False})

@app.get("/api/dataset/info")
@login_required
def dataset_info():
    dataset_id = request.args.get("id", type=int)
    with get_db() as conn:
        if dataset_id:
            row = conn.execute("SELECT * FROM uploaded_datasets WHERE id=?", (dataset_id,)).fetchone()
            if not row:
                return error("Dataset not found", 404)
            rows = [dict(row)]
        else:
            rows = [dict(r) for r in conn.execute(
                "SELECT * FROM uploaded_datasets ORDER BY uploaded_at DESC").fetchall()]
    data = []
    for row in rows:
        preview = None
        try:
            df = pd.read_csv(row["file_path"], nrows=10)
            preview = df.where(pd.notnull(df), None).to_dict(orient="records")
        except Exception:
            preview = []
        numeric = []
        categorical = []
        try:
            full = pd.read_csv(row["file_path"], nrows=100)
            numeric = full.select_dtypes(include=["number"]).columns.tolist()
            categorical = [c for c in full.columns if c not in numeric]
        except Exception:
            pass
        data.append({**row, "preview": preview, "numeric_columns": numeric, "categorical_columns": categorical})
    return ok(data[0] if dataset_id else data)

@app.post("/api/model/train")
@login_required
def train_model():
    body = request.get_json(silent=True) or {}
    dataset_id = body.get("dataset_id")
    epochs = min(max(int(body.get("epochs", 15)), 1), 100)
    target = body.get("target_column")
    with get_db() as conn:
        row = conn.execute("SELECT * FROM uploaded_datasets WHERE id=?", (dataset_id,)).fetchone()
    if not row:
        return error("Dataset not found", 404)
    try:
        df = pd.read_csv(row["file_path"])
        X_train, X_val, X_test, y_train, y_val, y_test, preprocessor, numeric, categorical = prepare_training(df, target)
        model = IntrusionModel(Config.MODEL_FOLDER)
        model.train(X_train, y_train, X_val, y_val, epochs)
        model_path, meta_path = model.save()
        preprocessor_path = str(Config.MODEL_FOLDER / "current_preprocessor.joblib")
        save_preprocessor(preprocessor_path, preprocessor)
        metrics = model.evaluate(X_test, y_test)
        classes = model.classes
        with get_db() as conn:
            cur = conn.execute(
                "INSERT INTO model_training_history(dataset_id,model_type,classification_type,epochs,"
                "accuracy,precision_score,recall_score,f1_score,confusion_matrix,history,model_path,preprocessing_path,status)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (dataset_id, model.model_type, "binary" if len(classes) <= 2 else "multiclass",
                 epochs, metrics["accuracy"], metrics["precision"], metrics["recall"], metrics["f1_score"],
                 json.dumps(metrics["confusion_matrix"]), json.dumps(metrics["history"]),
                 model_path, preprocessor_path, "completed")
            )
            training_id = cur.lastrowid
            conn.commit()
        return ok({
            "training_id": training_id,
            "model_type": model.model_type,
            "classes": classes,
            "classification_type": "binary" if len(classes) <= 2 else "multiclass",
            **metrics,
        })
    except Exception as exc:
        return error(str(exc), 422)

@app.get("/api/model/status")
@login_required
def model_status():
    with get_db() as conn:
        row = conn.execute(
            "SELECT m.*, d.original_filename, d.synthetic FROM model_training_history m "
            "LEFT JOIN uploaded_datasets d ON d.id=m.dataset_id ORDER BY m.training_date DESC LIMIT 1"
        ).fetchone()
    if not row:
        return ok({"trained": False, "model_type": "none", "message": "No trained model available"})
    data = dict(row)
    data["trained"] = True
    data["history"] = json.loads(data["history"] or "{}")
    data["confusion_matrix"] = json.loads(data["confusion_matrix"] or "[]")
    return ok(data)

@app.get("/api/model/metrics")
@login_required
def model_metrics():
    with get_db() as conn:
        row = conn.execute("SELECT * FROM model_training_history ORDER BY training_date DESC LIMIT 1").fetchone()
    if not row:
        return ok({})
    data = dict(row)
    data["history"] = json.loads(data["history"] or "{}")
    data["confusion_matrix"] = json.loads(data["confusion_matrix"] or "[]")
    return ok(data)

def load_current_model():
    with get_db() as conn:
        row = conn.execute("SELECT * FROM model_training_history ORDER BY training_date DESC LIMIT 1").fetchone()
    if not row:
        raise ValueError("No trained model available")
    model = IntrusionModel(Config.MODEL_FOLDER)
    model.load(row["model_path"], str(Path(row["model_path"]).with_suffix(".meta.joblib")))
    preprocessor = load_preprocessor(row["preprocessing_path"])
    return model, preprocessor, dict(row)

@app.post("/api/detection/analyze")
@login_required
def analyze():
    if "file" not in request.files:
        return error("No detection CSV uploaded")
    file = request.files["file"]
    original = secure_filename(file.filename)
    if not original.lower().endswith(".csv"):
        return error("Only CSV files are accepted")
    stored = f"detection_{uuid.uuid4().hex}_{original}"
    path = Config.UPLOAD_FOLDER / stored
    file.save(path)
    try:
        df = pd.read_csv(path)
        model, preprocessor, training = load_current_model()
        X, processed = transform_inference(df, preprocessor=preprocessor)
        labels, scores = model.predict(X)
        threshold = training.get("alert_threshold")
        results = []
        with get_db() as conn:
            dataset_cur = conn.execute(
                "INSERT INTO uploaded_datasets(filename,original_filename,file_path,file_size,row_count,column_count,synthetic)"
                " VALUES (?,?,?,?,?, ?,0)",
                (stored, original, str(path), path.stat().st_size, len(df), len(df.columns))
            )
            dataset_id = dataset_cur.lastrowid
            for i, (label, score) in enumerate(zip(labels, scores)):
                source = processed.iloc[i].get("source_ip", "Unknown") if "source_ip" in processed.columns else "Unknown"
                destination = processed.iloc[i].get("destination_ip", "Unknown") if "destination_ip" in processed.columns else "Unknown"
                is_normal = str(label).lower() in ("normal","benign","0")
                confidence = float(score)
                if is_normal:
                    severity = "LOW"
                elif confidence >= 0.95:
                    severity = "CRITICAL"
                elif confidence >= 0.85:
                    severity = "HIGH"
                elif confidence >= 0.70:
                    severity = "MEDIUM"
                else:
                    severity = "LOW"
                prediction = "Normal" if is_normal else "Attack"
                cur = conn.execute(
                    "INSERT INTO detection_results(dataset_id,source_ip,destination_ip,attack_category,prediction,"
                    "confidence,severity,record_index,record_payload) VALUES (?,?,?,?,?,?,?,?,?)",
                    (dataset_id, str(source), str(destination), str(label), prediction, confidence,
                     severity, i, json.dumps(processed.iloc[i].where(pd.notnull(processed.iloc[i]), None).to_dict()))
                )
                detection_id = cur.lastrowid
                if severity in ("HIGH","CRITICAL") and confidence >= Config.ALERT_THRESHOLD:
                    payload_key = f"{source}|{destination}|{label}|{i}"
                    duplicate = conn.execute(
                        "SELECT id FROM detection_results WHERE id < ? AND source_ip=? AND destination_ip=? "
                        "AND attack_category=?", (detection_id, str(source), str(destination), str(label))
                    ).fetchone()
                    if not duplicate:
                        alert_cur = conn.execute(
                            "INSERT INTO security_alerts(detection_id,title,severity,status) "
                            "VALUES (?,?,?, 'open')",
                            (detection_id, f"Potential {label} intrusion detected", severity)
                        )
                        alert_id = alert_cur.lastrowid
                        delivered, alert_error = send_alert_email({
                            "severity": severity, "title": f"Potential {label} intrusion detected",
                            "timestamp": datetime.utcnow().isoformat(), "category": str(label),
                            "confidence": confidence, "source_ip": str(source),
                            "destination_ip": str(destination),
                        })
                        recipient = os.getenv("ADMIN_EMAIL") or ""
                        conn.execute(
                            "INSERT INTO email_notification_logs(alert_id,recipient,subject,status,error) "
                            "VALUES (?,?,?,?,?)",
                            (alert_id, recipient, f"[{severity}] Potential {label} intrusion detected",
                             "sent" if delivered else "failed", alert_error)
                        )
                results.append({
                    "id": detection_id, "attack_category": str(label), "prediction": prediction,
                    "confidence": confidence, "severity": severity,
                    "source_ip": str(source), "destination_ip": str(destination),
                })
            conn.commit()
        return ok({"count": len(results), "dataset_id": dataset_id, "results": results[:100]})
    except Exception as exc:
        path.unlink(missing_ok=True)
        return error(str(exc), 422)

@app.get("/api/detection/results")
@login_required
def detection_results():
    page = request.args.get("page", 1, type=int)
    limit = min(request.args.get("limit", 50, type=int), 500)
    offset = (page - 1) * limit
    severity = request.args.get("severity")
    category = request.args.get("category")
    query = "FROM detection_results WHERE 1=1"
    params = []
    if severity:
        query += " AND severity=?"; params.append(severity)
    if category:
        query += " AND attack_category=?"; params.append(category)
    with get_db() as conn:
        count = conn.execute("SELECT COUNT(*) " + query, params).fetchone()[0]
        rows = conn.execute("SELECT * " + query + " ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                             params + [limit, offset]).fetchall()
    return ok({"items": [dict(r) for r in rows], "page": page, "limit": limit, "total": count})

@app.get("/api/detection/alerts")
@login_required
def alerts():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT a.*, d.source_ip,d.destination_ip,d.attack_category,d.confidence,d.record_payload "
            "FROM security_alerts a JOIN detection_results d ON d.id=a.detection_id "
            "ORDER BY a.created_at DESC"
        ).fetchall()
    return ok([dict(r) for r in rows])

@app.get("/api/dashboard/stats")
@login_required
def dashboard_stats():
    with get_db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM detection_results").fetchone()[0]
        normal = conn.execute("SELECT COUNT(*) FROM detection_results WHERE prediction='Normal'").fetchone()[0]
        attacks = conn.execute("SELECT COUNT(*) FROM detection_results WHERE prediction='Attack'").fetchone()[0]
        critical = conn.execute("SELECT COUNT(*) FROM detection_results WHERE severity='CRITICAL'").fetchone()[0]
    return ok({
        "total_records": total, "normal_traffic": normal, "detected_attacks": attacks,
        "critical_alerts": critical,
        "detection_rate": round(attacks / total * 100, 2) if total else 0,
    })

@app.get("/api/dashboard/charts")
@login_required
def dashboard_charts():
    with get_db() as conn:
        categories = conn.execute(
            "SELECT attack_category,COUNT(*) count FROM detection_results GROUP BY attack_category"
        ).fetchall()
        severities = conn.execute(
            "SELECT severity,COUNT(*) count FROM detection_results GROUP BY severity"
        ).fetchall()
        timeline = conn.execute(
            "SELECT substr(timestamp,1,10) date,COUNT(*) total,"
            "SUM(CASE WHEN prediction='Attack' THEN 1 ELSE 0 END) attacks "
            "FROM detection_results GROUP BY substr(timestamp,1,10) ORDER BY date"
        ).fetchall()
    return ok({
        "categories": [dict(r) for r in categories],
        "severities": [dict(r) for r in severities],
        "timeline": [dict(r) for r in timeline],
    })

@app.post("/api/alerts/test-email")
@login_required
def test_email():
    try:
        send_test_email()
        recipient = os.getenv("ADMIN_EMAIL") or ""
        with get_db() as conn:
            conn.execute(
                "INSERT INTO email_notification_logs(alert_id,recipient,subject,status) VALUES (NULL,?,?, 'sent')",
                (recipient, "Network Intrusion Detector - Test Alert")
            )
            conn.commit()
        return ok({"delivered": True})
    except Exception as exc:
        return error(str(exc), 422)

@app.get("/api/alerts/email-status")
@login_required
def email_status():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM email_notification_logs ORDER BY sent_at DESC LIMIT 100").fetchall()
    return ok([dict(r) for r in rows])

@app.get("/api/reports/export")
@login_required
def export_report():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM detection_results ORDER BY timestamp DESC").fetchall()
    path = Config.REPORT_FOLDER / f"detection_report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    fields = ["timestamp","source_ip","destination_ip","attack_category","prediction","confidence","severity","record_index"]
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            data = {field: row[field] for field in fields}
            for key in ("timestamp","source_ip","destination_ip","attack_category","prediction","severity"):
                value = str(data[key] or "")
                if value.startswith(("=", "+", "-", "@")):
                    data[key] = "'" + value
            writer.writerow(data)
    return send_file(path, as_attachment=True, download_name=path.name, mimetype="text/csv")

@app.errorhandler(413)
def too_large(exc):
    return error("Uploaded file exceeds the configured size limit", 413)
