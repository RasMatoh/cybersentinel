"""Machine learning pipeline for CyberSentinel."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier, VotingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler

from agent.constants import (
    ALL_CATEGORIES,
    DEFAULT_MODEL_PATH,
    GB_ESTIMATORS,
    GB_LEARNING_RATE,
    LR_C,
    LR_MAX_ITER,
    NUMERIC_FEATURES,
    RF_ESTIMATORS,
    RF_MAX_DEPTH,
    SYNTHETIC_DEFAULT_SAMPLES,
    TEST_RANDOM_STATE,
    TCP_FLAG_ENCODING,
)
from agent.data_generator import DataGenerator

logger = logging.getLogger(__name__)


class MLPipeline:
    """Train, persist, load, and run the CyberSentinel ML ensemble."""

    def __init__(self, model_path: str | Path = DEFAULT_MODEL_PATH) -> None:
        """Initialize the pipeline with model artifact location."""
        self.model_path = Path(model_path)
        self.label_encoder = LabelEncoder()
        self.pipeline: Pipeline | None = None
        self.categories = ALL_CATEGORIES

    def train(
        self,
        dataset_path: str | Path | None = None,
        samples: int = SYNTHETIC_DEFAULT_SAMPLES,
        persist: bool = True,
    ) -> dict[str, Any]:
        """Train the ensemble from NSL-KDD-like CSV data or synthetic data."""
        dataset = self._load_dataset(dataset_path, samples)
        x_data = dataset[NUMERIC_FEATURES].astype(float)
        y_data = self.label_encoder.fit_transform(dataset["label"].astype(str))

        x_train, x_test, y_train, y_test = train_test_split(
            x_data,
            y_data,
            test_size=0.2,
            random_state=TEST_RANDOM_STATE,
            stratify=y_data,
        )
        self.pipeline = Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "ensemble",
                    VotingClassifier(
                        estimators=[
                            ("rf", RandomForestClassifier(n_estimators=RF_ESTIMATORS, max_depth=RF_MAX_DEPTH, random_state=TEST_RANDOM_STATE)),
                            ("gb", GradientBoostingClassifier(n_estimators=GB_ESTIMATORS, learning_rate=GB_LEARNING_RATE, random_state=TEST_RANDOM_STATE)),
                            ("lr", LogisticRegression(max_iter=LR_MAX_ITER, C=LR_C, random_state=TEST_RANDOM_STATE)),
                        ],
                        voting="soft",
                    ),
                ),
            ]
        )
        self.pipeline.fit(x_train, y_train)
        probabilities = self.pipeline.predict_proba(x_test)
        predictions = np.argmax(probabilities, axis=1)
        report_text = classification_report(y_test, predictions, target_names=self.label_encoder.classes_)
        matrix = confusion_matrix(y_test, predictions)
        roc_auc = self._roc_auc_by_class(y_test, probabilities)

        logger.info("Classification report:\n%s", report_text)
        logger.info("Confusion matrix:\n%s", matrix)
        logger.info("ROC-AUC per class: %s", roc_auc)
        print(report_text)
        print(matrix)
        print(roc_auc)

        if persist:
            self.save()
        return {"classification_report": report_text, "confusion_matrix": matrix.tolist(), "roc_auc": roc_auc}

    def predict(self, features: dict[str, Any]) -> tuple[str, float, dict[str, float]]:
        """Predict category, confidence, and probabilities for one feature dictionary."""
        if self.pipeline is None:
            self.load()
        if self.pipeline is None:
            raise RuntimeError("ML pipeline is not trained or loaded")

        row = pd.DataFrame([self._normalize_features(features)], columns=NUMERIC_FEATURES)
        probabilities = self.pipeline.predict_proba(row)[0]
        classes = list(self.label_encoder.classes_)
        probability_map = {category: float(probabilities[index]) for index, category in enumerate(classes)}
        best_index = int(np.argmax(probabilities))
        return classes[best_index], float(probabilities[best_index]), probability_map

    def save(self) -> None:
        """Persist the trained ensemble and label encoder to disk."""
        if self.pipeline is None:
            raise RuntimeError("Cannot save an untrained pipeline")
        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"pipeline": self.pipeline, "label_encoder": self.label_encoder}, self.model_path)
        logger.info("Saved model artifact to %s", self.model_path)

    def load(self) -> None:
        """Load a trained ensemble and label encoder from disk."""
        artifact = joblib.load(self.model_path)
        self.pipeline = artifact["pipeline"]
        self.label_encoder = artifact["label_encoder"]

    def _load_dataset(self, dataset_path: str | Path | None, samples: int) -> pd.DataFrame:
        """Load a compatible dataset or generate synthetic data by default."""
        if dataset_path is not None and Path(dataset_path).exists():
            dataset = pd.read_csv(dataset_path)
            missing = set(NUMERIC_FEATURES + ["label"]) - set(dataset.columns)
            if missing:
                raise ValueError(f"Dataset missing required columns: {sorted(missing)}")
            return dataset[NUMERIC_FEATURES + ["label"]]
        logger.info("NSL-KDD subset not present; generating synthetic dataset")
        return DataGenerator().generate(samples)

    def _normalize_features(self, features: dict[str, Any]) -> dict[str, float]:
        """Normalize raw feature dict values into numeric ML features."""
        normalized: dict[str, float] = {}
        for feature in NUMERIC_FEATURES:
            if feature == "tcp_flags_encoded":
                normalized[feature] = float(self._encode_tcp_flags(features.get("tcp_flags", features.get(feature, 0))))
            else:
                normalized[feature] = float(features.get(feature) or 0.0)
        return normalized

    def _encode_tcp_flags(self, value: Any) -> int:
        """Encode TCP flags into an integer feature."""
        if isinstance(value, int):
            return value
        text = str(value).upper()
        if text in {"SYN", "S"}:
            return TCP_FLAG_ENCODING["S"]
        return sum(TCP_FLAG_ENCODING.get(flag, 0) for flag in text)

    def _roc_auc_by_class(self, y_true: np.ndarray, probabilities: np.ndarray) -> dict[str, float | None]:
        """Compute ROC-AUC for each class where possible."""
        scores: dict[str, float | None] = {}
        for index, category in enumerate(self.label_encoder.classes_):
            binary_true = (y_true == index).astype(int)
            try:
                scores[str(category)] = float(roc_auc_score(binary_true, probabilities[:, index]))
            except ValueError:
                scores[str(category)] = None
        return scores


def main() -> None:
    """Train and persist the default model."""
    logging.basicConfig(level=logging.INFO)
    MLPipeline().train()


if __name__ == "__main__":
    main()
