"""Synthetic data generation for CyberSentinel model training."""

from __future__ import annotations

import logging
from dataclasses import dataclass

import numpy as np
import pandas as pd

from agent.constants import ALL_CATEGORIES, NUMERIC_FEATURES, SYNTHETIC_RANDOM_STATE

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class DataGenerator:
    """Generate realistic synthetic network flow features for supported classes."""

    random_state: int = SYNTHETIC_RANDOM_STATE

    def generate(self, samples: int) -> pd.DataFrame:
        """Return a labeled synthetic dataset with numeric model features."""
        if samples <= 0:
            raise ValueError("samples must be positive")

        rng = np.random.default_rng(self.random_state)
        per_class = samples // len(ALL_CATEGORIES)
        remainder = samples % len(ALL_CATEGORIES)
        frames: list[pd.DataFrame] = []

        for index, category in enumerate(ALL_CATEGORIES):
            count = per_class + (1 if index < remainder else 0)
            frames.append(self._generate_category(category, count, rng))

        dataset = pd.concat(frames, ignore_index=True)
        dataset = dataset.sample(frac=1.0, random_state=self.random_state).reset_index(drop=True)
        logger.info("Generated %s synthetic samples", len(dataset))
        return dataset

    def _generate_category(self, category: str, count: int, rng: np.random.Generator) -> pd.DataFrame:
        """Generate feature rows for one category."""
        if category == "Port Scan":
            data = {
                "packet_length": rng.normal(64, 12, count),
                "src_port": rng.integers(1024, 65535, count),
                "dst_port": rng.integers(1, 1025, count),
                "flow_packet_count": rng.integers(18, 120, count),
                "flow_byte_count": rng.normal(6000, 1600, count),
                "flow_duration": rng.uniform(1, 10, count),
                "inter_arrival_time": rng.uniform(0.01, 0.5, count),
                "tcp_flags_encoded": np.full(count, 2),
            }
        elif category == "DoS":
            packet_count = rng.integers(1001, 7000, count)
            data = {
                "packet_length": rng.normal(900, 280, count),
                "src_port": rng.integers(1024, 65535, count),
                "dst_port": rng.choice([80, 443, 53, 123], count),
                "flow_packet_count": packet_count,
                "flow_byte_count": packet_count * rng.normal(850, 120, count),
                "flow_duration": rng.uniform(0.5, 5, count),
                "inter_arrival_time": rng.uniform(0.0005, 0.02, count),
                "tcp_flags_encoded": rng.choice([2, 16, 24], count),
            }
        elif category == "SQL Injection":
            data = {
                "packet_length": rng.normal(780, 180, count),
                "src_port": rng.integers(1024, 65535, count),
                "dst_port": rng.choice([80, 443, 8080, 8000], count),
                "flow_packet_count": rng.integers(4, 80, count),
                "flow_byte_count": rng.normal(18000, 4500, count),
                "flow_duration": rng.uniform(0.2, 20, count),
                "inter_arrival_time": rng.uniform(0.05, 2, count),
                "tcp_flags_encoded": rng.choice([16, 24], count),
            }
        elif category == "Brute Force":
            data = {
                "packet_length": rng.normal(180, 60, count),
                "src_port": rng.integers(1024, 65535, count),
                "dst_port": rng.choice([22, 21, 80, 443], count),
                "flow_packet_count": rng.integers(11, 300, count),
                "flow_byte_count": rng.normal(35000, 9000, count),
                "flow_duration": rng.uniform(3, 30, count),
                "inter_arrival_time": rng.uniform(0.1, 3, count),
                "tcp_flags_encoded": rng.choice([16, 24], count),
            }
        elif category == "C2 Beaconing":
            data = {
                "packet_length": rng.normal(220, 45, count),
                "src_port": rng.integers(1024, 65535, count),
                "dst_port": rng.choice([53, 80, 443, 8443], count),
                "flow_packet_count": rng.integers(5, 90, count),
                "flow_byte_count": rng.normal(12000, 3500, count),
                "flow_duration": rng.uniform(60, 3600, count),
                "inter_arrival_time": rng.normal(30, 1.2, count),
                "tcp_flags_encoded": rng.choice([16, 24], count),
            }
        elif category == "Benign":
            data = {
                "packet_length": rng.normal(520, 240, count),
                "src_port": rng.integers(1024, 65535, count),
                "dst_port": rng.choice([53, 80, 443, 993, 995, 587], count),
                "flow_packet_count": rng.integers(1, 300, count),
                "flow_byte_count": rng.normal(40000, 22000, count),
                "flow_duration": rng.uniform(0.01, 300, count),
                "inter_arrival_time": rng.uniform(0.01, 15, count),
                "tcp_flags_encoded": rng.choice([2, 16, 18, 24], count),
            }
        else:
            raise ValueError(f"Unsupported category: {category}")

        frame = pd.DataFrame(data)
        for feature in NUMERIC_FEATURES:
            frame[feature] = frame[feature].clip(lower=0)
        frame["label"] = category
        return frame


def main() -> None:
    """Generate a preview dataset when executed as a module."""
    logging.basicConfig(level=logging.INFO)
    dataset = DataGenerator().generate(1000)
    print(dataset.head().to_string(index=False))


if __name__ == "__main__":
    main()
