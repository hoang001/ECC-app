from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


DEFAULT_DATA_DIR = Path("data")


class PrimeStorage:
    def __init__(self, data_dir: str | Path = DEFAULT_DATA_DIR) -> None:
        self.data_dir = Path(data_dir)
        self.generated_primes_path = self.data_dir / "generated_primes.json"
        self.prime_generation_runs_path = self.data_dir / "prime_generation_runs.json"
        self.custom_curves_path = self.data_dir / "custom_curves.json"
        self.custom_curve_crypto_runs_path = self.data_dir / "custom_curve_crypto_runs.json"
        self.ensure_files()

    def ensure_files(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        for path in (
            self.generated_primes_path,
            self.prime_generation_runs_path,
            self.custom_curves_path,
            self.custom_curve_crypto_runs_path,
        ):
            if not path.exists():
                self._save_json(path, [])

    def _load_json_list(self, path: Path) -> list[dict[str, Any]]:
        try:
            if not path.exists() or path.stat().st_size == 0:
                return []
            with path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
            return list(data) if isinstance(data, list) else []
        except (json.JSONDecodeError, OSError, TypeError):
            return []

    def _save_json(self, path: Path, data: list[dict[str, Any]]) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        temp_path = path.with_suffix(path.suffix + ".tmp")
        with temp_path.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(temp_path, path)

    def load_generated_primes(self) -> list[dict[str, Any]]:
        return self._load_json_list(self.generated_primes_path)

    def save_generated_prime(self, record: dict[str, Any]) -> dict[str, Any]:
        prime_id = str(record.get("prime_id", "")).strip()
        if not prime_id:
            raise ValueError("prime_id is required")
        records = self.load_generated_primes()
        updated = False
        for idx, existing in enumerate(records):
            if existing.get("prime_id") == prime_id:
                records[idx] = dict(record)
                updated = True
                break
        if not updated:
            records.append(dict(record))
        self._save_json(self.generated_primes_path, records)
        return dict(record)

    def load_prime_generation_runs(self) -> list[dict[str, Any]]:
        return self._load_json_list(self.prime_generation_runs_path)

    def save_prime_generation_run(self, record: dict[str, Any]) -> dict[str, Any]:
        run_id = str(record.get("run_id", "")).strip()
        if not run_id:
            raise ValueError("run_id is required")
        records = self.load_prime_generation_runs()
        updated = False
        for idx, existing in enumerate(records):
            if existing.get("run_id") == run_id:
                records[idx] = dict(record)
                updated = True
                break
        if not updated:
            records.append(dict(record))
        self._save_json(self.prime_generation_runs_path, records)
        return dict(record)

    def save_largest_prime_result(self, result: dict[str, Any]) -> dict[str, Any]:
        success_prime_ids: list[str] = []
        for success in result.get("successes", []):
            record = dict(success)
            self.save_generated_prime(record)
            success_prime_ids.append(str(record["prime_id"]))

        run_record = {
            "run_id": result.get("run_id"),
            "started_at": result.get("started_at"),
            "finished_at": result.get("finished_at"),
            "start_bits": result.get("start_bits"),
            "max_bits": result.get("max_bits"),
            "step_bits": result.get("step_bits"),
            "rounds": result.get("rounds"),
            "time_limit_seconds": result.get("time_limit_seconds"),
            "total_time_ms": result.get("total_time_ms"),
            "best_prime_id": result.get("best_prime_id"),
            "best_bits": result.get("best_bits"),
            "attempted_bits": result.get("attempted_bits", []),
            "success_prime_ids": success_prime_ids,
            "failures": result.get("failures", []),
            "stopped_reason": result.get("stopped_reason"),
        }
        self.save_prime_generation_run(run_record)
        return run_record

    def get_prime_runs_summary(self) -> list[dict[str, Any]]:
        return [
            {
                "run_id": run.get("run_id"),
                "started_at": run.get("started_at"),
                "time_limit_seconds": run.get("time_limit_seconds"),
                "start_bits": run.get("start_bits"),
                "max_bits": run.get("max_bits"),
                "step_bits": run.get("step_bits"),
                "rounds": run.get("rounds"),
                "best_bits": run.get("best_bits"),
                "total_time_ms": run.get("total_time_ms"),
                "stopped_reason": run.get("stopped_reason"),
            }
            for run in self.load_prime_generation_runs()
        ]

    def get_largest_prime_record(self) -> dict[str, Any] | None:
        records = self.load_generated_primes()
        if not records:
            return None
        return max(records, key=lambda row: int(row.get("bits") or 0))

    def load_custom_curves(self) -> list[dict[str, Any]]:
        return self._load_json_list(self.custom_curves_path)

    def save_custom_curve(self, record: dict[str, Any]) -> dict[str, Any]:
        curve_id = str(record.get("curve_id", "")).strip()
        if not curve_id:
            raise ValueError("curve_id is required")
        records = self.load_custom_curves()
        updated = False
        for idx, existing in enumerate(records):
            if existing.get("curve_id") == curve_id:
                records[idx] = dict(record)
                updated = True
                break
        if not updated:
            records.append(dict(record))
        self._save_json(self.custom_curves_path, records)
        return dict(record)

    def get_custom_curve(self, curve_id: str) -> dict[str, Any] | None:
        return next((record for record in self.load_custom_curves() if record.get("curve_id") == curve_id), None)

    def load_custom_curve_crypto_runs(self) -> list[dict[str, Any]]:
        return self._load_json_list(self.custom_curve_crypto_runs_path)

    def save_custom_curve_crypto_run(self, record: dict[str, Any]) -> dict[str, Any]:
        run_id = str(record.get("run_id", "")).strip()
        if not run_id:
            raise ValueError("run_id is required")
        records = self.load_custom_curve_crypto_runs()
        updated = False
        for idx, existing in enumerate(records):
            if existing.get("run_id") == run_id:
                records[idx] = dict(record)
                updated = True
                break
        if not updated:
            records.append(dict(record))
        self._save_json(self.custom_curve_crypto_runs_path, records)
        return dict(record)
