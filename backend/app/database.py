import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .config import Config

SCHEMA = """
CREATE TABLE IF NOT EXISTS uploaded_datasets (
 id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL, original_filename TEXT,
 file_path TEXT NOT NULL, file_size INTEGER, row_count INTEGER, column_count INTEGER,
 synthetic INTEGER DEFAULT 0, uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS model_training_history (
 id INTEGER PRIMARY KEY AUTOINCREMENT, dataset_id INTEGER, model_type TEXT,
 classification_type TEXT, training_date TEXT DEFAULT CURRENT_TIMESTAMP,
 epochs INTEGER, accuracy REAL, precision_score REAL, recall_score REAL, f1_score REAL,
 confusion_matrix TEXT, history TEXT, model_path TEXT, preprocessing_path TEXT,
 status TEXT DEFAULT 'completed', FOREIGN KEY(dataset_id) REFERENCES uploaded_datasets(id)
);
CREATE TABLE IF NOT EXISTS detection_results (
 id INTEGER PRIMARY KEY AUTOINCREMENT, dataset_id INTEGER, source_ip TEXT, destination_ip TEXT,
 attack_category TEXT, prediction TEXT, confidence REAL, severity TEXT,
 record_index INTEGER, timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
 record_payload TEXT,
 FOREIGN KEY(dataset_id) REFERENCES uploaded_datasets(id)
);
CREATE TABLE IF NOT EXISTS security_alerts (
 id INTEGER PRIMARY KEY AUTOINCREMENT, detection_id INTEGER, title TEXT, severity TEXT,
 status TEXT DEFAULT 'open', acknowledged INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(detection_id) REFERENCES detection_results(id)
);
CREATE TABLE IF NOT EXISTS email_notification_logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id INTEGER, recipient TEXT, subject TEXT,
 status TEXT, error TEXT, sent_at TEXT DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(alert_id) REFERENCES security_alerts(id)
);
CREATE TABLE IF NOT EXISTS application_settings (
 key TEXT PRIMARY KEY, value TEXT
);
"""

def init_db():
    Path(Config.DATABASE).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(Config.DATABASE) as conn:
        conn.executescript(SCHEMA)
        conn.execute("INSERT OR IGNORE INTO application_settings(key,value) VALUES ('alert_threshold',?)",
                     (str(Config.ALERT_THRESHOLD),))

@contextmanager
def get_db():
    conn = sqlite3.connect(Config.DATABASE)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()
