import io
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.main import app
from app.database import init_db, get_db
from app.preprocessing import prepare_training
from app.main import generate_synthetic
from app.model_service import IntrusionModel
from app.config import Config


class ApplicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        cls.app = app
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()
        cls.client.post("/api/auth/login", json={
            "username": Config.ADMIN_USERNAME,
            "password": Config.ADMIN_PASSWORD,
        })

    def test_health(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["success"])

    def test_synthetic_training_and_metrics(self):
        df = generate_synthetic(300)
        X_train, X_val, X_test, y_train, y_val, y_test, prep, _, _ = prepare_training(df)
        model = IntrusionModel(Config.MODEL_FOLDER)
        model.train(X_train, y_train, X_val, y_val, epochs=2)
        metrics = model.evaluate(X_test, y_test)
        self.assertIn("accuracy", metrics)
        self.assertGreaterEqual(metrics["accuracy"], 0.0)
        self.assertLessEqual(metrics["accuracy"], 1.0)
        self.assertEqual(len(metrics["confusion_matrix"]), 2)

    def test_csv_upload_validation(self):
        response = self.client.post("/api/dataset/upload", data={
            "file": (io.BytesIO(b"label,packet_rate\nNormal,10\nAttack,900\n"), "traffic.csv")
        }, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["success"])

    def test_reject_non_csv_upload(self):
        response = self.client.post("/api/dataset/upload", data={
            "file": (io.BytesIO(b"not csv"), "traffic.txt")
        }, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 400)

    def test_synthetic_endpoint(self):
        response = self.client.post("/api/dataset/synthetic", json={"rows": 200})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["data"]["synthetic"])

    def test_database_tables_exist(self):
        with get_db() as conn:
            tables = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
        self.assertIn("detection_results", tables)
        self.assertIn("model_training_history", tables)


if __name__ == "__main__":
    unittest.main()
