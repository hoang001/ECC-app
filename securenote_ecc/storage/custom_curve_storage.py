from __future__ import annotations

from pathlib import Path
from typing import Any

from .prime_storage import PrimeStorage


class CustomCurveStorage:
    """Wrapper storage rieng cho custom curve demo, uy quyen sang PrimeStorage."""

    def __init__(self, data_dir: str | Path = "data") -> None:
        self._store = PrimeStorage(data_dir)

    def load_custom_curves(self) -> list[dict[str, Any]]:
        return self._store.load_custom_curves()

    def save_custom_curve(self, record: dict[str, Any]) -> dict[str, Any]:
        return self._store.save_custom_curve(record)

    def get_custom_curve(self, curve_id: str) -> dict[str, Any] | None:
        return self._store.get_custom_curve(curve_id)

    def load_custom_curve_crypto_runs(self) -> list[dict[str, Any]]:
        return self._store.load_custom_curve_crypto_runs()

    def save_custom_curve_crypto_run(self, record: dict[str, Any]) -> dict[str, Any]:
        return self._store.save_custom_curve_crypto_run(record)
