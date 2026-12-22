import json
from pathlib import Path
import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix

try:
    import tensorflow as tf
    from tensorflow.keras import Sequential
    from tensorflow.keras.layers import Dense, Dropout, Input
except Exception:
    tf = None

class IntrusionModel:
    def __init__(self, model_folder):
        self.model_folder = Path(model_folder)
        self.model_folder.mkdir(parents=True, exist_ok=True)
        self.model = None
        self.classes = None
        self.history = None
        self.model_type = "not-trained"

    def train(self, X_train, y_train, X_val, y_val, epochs=15):
        self.classes = np.unique(y_train).tolist()
        self.history = {"loss": [], "accuracy": [], "val_loss": [], "val_accuracy": []}

        if tf is not None:
            binary = len(self.classes) <= 2
            output_units = 1 if binary else len(self.classes)
            activation = "sigmoid" if binary else "softmax"
            loss = "binary_crossentropy" if binary else "sparse_categorical_crossentropy"
            if not binary:
                class_to_idx = {label: i for i, label in enumerate(self.classes)}
                y_train_enc = np.array([class_to_idx[str(v)] for v in y_train])
                y_val_enc = np.array([class_to_idx[str(v)] for v in y_val])
            else:
                # A label is malicious if it is not a normal/benign label.
                def encode(values):
                    return np.array([0 if str(v).lower() in ("normal","benign","0","no attack") else 1 for v in values])
                y_train_enc = encode(y_train)
                y_val_enc = encode(y_val)
            model = Sequential([
                Input(shape=(X_train.shape[1],)),
                Dense(128, activation="relu"),
                Dropout(0.25),
                Dense(64, activation="relu"),
                Dropout(0.20),
                Dense(output_units, activation=activation),
            ])
            model.compile(optimizer="adam", loss=loss, metrics=["accuracy"])
            callback = tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=3, restore_best_weights=True)
            result = model.fit(X_train, y_train_enc, validation_data=(X_val, y_val_enc),
                               epochs=epochs, batch_size=64, callbacks=[callback], verbose=0)
            self.model = model
            self.model_type = "tensorflow-keras"
            for key in ("loss", "accuracy", "val_loss", "val_accuracy"):
                self.history[key] = [float(v) for v in result.history.get(key, [])]
            return y_train_enc, y_val_enc

        # Portable fallback for Python runtimes not yet supported by TensorFlow.
        binary = len(self.classes) <= 2
        class_to_idx = {label: i for i, label in enumerate(self.classes)}
        y_train_enc = np.array([0 if str(v).lower() in ("normal","benign","0","no attack")
                                else (class_to_idx[str(v)] if not binary else 1) for v in y_train])
        y_val_enc = np.array([0 if str(v).lower() in ("normal","benign","0","no attack")
                              else (class_to_idx[str(v)] if not binary else 1) for v in y_val])
        model = LogisticRegression(max_iter=500, class_weight="balanced")
        model.fit(X_train, y_train_enc)
        self.model = model
        self.model_type = "scikit-learn-logistic-fallback"
        return y_train_enc, y_val_enc

    def predict(self, X):
        if self.model is None:
            raise ValueError("No trained model is loaded.")
        if self.model_type == "tensorflow-keras":
            probabilities = self.model.predict(X, verbose=0)
            if probabilities.shape[1] == 1:
                scores = probabilities[:, 0]
                labels = ["Normal" if s < 0.5 else "Attack" for s in scores]
            else:
                indices = np.argmax(probabilities, axis=1)
                labels = [self.classes[int(i)] for i in indices]
                scores = probabilities[np.arange(len(probabilities)), indices]
            return labels, scores
        probabilities = self.model.predict_proba(X)
        indices = np.argmax(probabilities, axis=1)
        scores = probabilities[np.arange(len(probabilities)), indices]
        labels = [self.model.classes_[int(i)] for i in indices]
        names = []
        for label in labels:
            if str(label) == "0":
                names.append("Normal")
            else:
                names.append(str(self.classes[int(label)] if int(label) < len(self.classes) else label))
        return names, scores

    def evaluate(self, X_test, y_test, y_test_enc=None):
        labels, scores = self.predict(X_test)
        y_true = np.array([0 if str(v).lower() in ("normal","benign","0","no attack") else 1 for v in y_test])
        y_pred = np.array([0 if str(v).lower() in ("normal","benign","0","no attack") else 1 for v in labels])
        precision, recall, f1, _ = precision_recall_fscore_support(y_true, y_pred, average="binary", zero_division=0)
        cm = confusion_matrix(y_true, y_pred).tolist()
        return {
            "accuracy": float(accuracy_score(y_true, y_pred)),
            "precision": float(precision),
            "recall": float(recall),
            "f1_score": float(f1),
            "confusion_matrix": cm,
            "history": self.history,
        }

    def save(self, name="intrusion_model"):
        model_path = self.model_folder / f"{name}.keras"
        meta_path = self.model_folder / f"{name}.meta.joblib"
        if self.model_type == "tensorflow-keras":
            self.model.save(model_path)
        else:
            model_path = self.model_folder / f"{name}.joblib"
            joblib.dump(self.model, model_path)
        joblib.dump({"classes": self.classes, "model_type": self.model_type}, meta_path)
        return str(model_path), str(meta_path)

    def load(self, model_path, meta_path):
        meta = joblib.load(meta_path)
        self.classes = meta["classes"]
        self.model_type = meta["model_type"]
        if self.model_type == "tensorflow-keras":
            self.model = tf.keras.models.load_model(model_path)
        else:
            self.model = joblib.load(model_path)
