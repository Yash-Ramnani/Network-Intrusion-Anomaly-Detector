from pathlib import Path
import json
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.compose import ColumnTransformer
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
import joblib

def find_target(df):
    candidates = ["label", "attack", "class", "target", "category", "attack_category", "type"]
    for name in candidates:
        if name.lower() in [c.lower() for c in df.columns]:
            return next(c for c in df.columns if c.lower() == name.lower())
    raise ValueError("No target column found. Use a column named label, attack, class, target, category, or type.")

def clean_dataset(df):
    df = df.drop_duplicates().replace([np.inf, -np.inf], np.nan)
    df = df.dropna(axis=1, how="all")
    return df

def prepare_training(df, target_column=None, test_size=0.2, val_size=0.2):
    df = clean_dataset(df)
    target = target_column or find_target(df)
    if target not in df.columns:
        raise ValueError(f"Target column '{target}' was not found.")
    y_raw = df[target].fillna("Unknown").astype(str).str.strip()
    X = df.drop(columns=[target])
    X = X.loc[:, ~X.columns.astype(str).str.contains(r"^(unnamed|index|id)$", case=False)]

    numeric = X.select_dtypes(include=["number"]).columns.tolist()
    categorical = [c for c in X.columns if c not in numeric]
    numeric_pipe = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
    ])
    categorical_pipe = Pipeline([
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("encoder", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
    ])
    transformers = []
    if numeric:
        transformers.append(("num", numeric_pipe, numeric))
    if categorical:
        transformers.append(("cat", categorical_pipe, categorical))
    if not transformers:
        raise ValueError("Dataset has no usable feature columns.")
    preprocessor = ColumnTransformer(transformers)
    X_train_full, X_test, y_train_full, y_test = train_test_split(
        X, y_raw, test_size=test_size, random_state=42, stratify=y_raw if y_raw.nunique() > 1 else None
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_train_full, y_train_full, test_size=val_size, random_state=42,
        stratify=y_train_full if y_train_full.nunique() > 1 else None
    )
    X_train = preprocessor.fit_transform(X_train)
    X_val = preprocessor.transform(X_val)
    X_test = preprocessor.transform(X_test)
    return X_train, X_val, X_test, y_train, y_val, y_test, preprocessor, numeric, categorical

def transform_inference(df, target_column=None, preprocessor=None):
    if preprocessor is None:
        raise ValueError("No preprocessing pipeline is available.")
    data = clean_dataset(df)
    if target_column and target_column in data.columns:
        data = data.drop(columns=[target_column])
    data = data.loc[:, ~data.columns.astype(str).str.contains(r"^(unnamed|index|id)$", case=False)]
    fitted_columns = getattr(preprocessor, "feature_names_in_", None)
    if fitted_columns is not None:
        missing = [column for column in fitted_columns if column not in data.columns]
        if missing:
            raise ValueError("Detection CSV is missing trained feature columns: " + ", ".join(missing[:10]))
        data = data.loc[:, list(fitted_columns)]
    return preprocessor.transform(data), data

def save_preprocessor(path, preprocessor):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(preprocessor, path)

def load_preprocessor(path):
    return joblib.load(path)
