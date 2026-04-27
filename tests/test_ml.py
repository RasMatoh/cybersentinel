"""Unit tests for CyberSentinel ML pipeline."""

from __future__ import annotations

from pathlib import Path

from agent.data_generator import DataGenerator
from agent.ml_pipeline import MLPipeline


def test_model_trains_without_error(tmp_path: Path) -> None:
    """Model fits on 1000 synthetic samples."""
    pipeline = MLPipeline(model_path=tmp_path / "ensemble.pkl")
    pipeline.train(samples=1000, persist=False)


def test_predict_returns_valid_category(tmp_path: Path) -> None:
    """Predict returns a known category."""
    pipeline = MLPipeline(model_path=tmp_path / "ensemble.pkl")
    pipeline.train(samples=1000, persist=False)
    sample = DataGenerator().generate(1).drop(columns=["label"]).iloc[0].to_dict()
    category, _, _ = pipeline.predict(sample)
    assert category in ["Port Scan", "DoS", "SQL Injection", "Brute Force", "C2 Beaconing", "Benign"]


def test_confidence_is_bounded(tmp_path: Path) -> None:
    """Predict confidence is bounded from zero to one."""
    pipeline = MLPipeline(model_path=tmp_path / "ensemble.pkl")
    pipeline.train(samples=1000, persist=False)
    sample = DataGenerator().generate(1).drop(columns=["label"]).iloc[0].to_dict()
    _, confidence, _ = pipeline.predict(sample)
    assert 0.0 <= confidence <= 1.0
