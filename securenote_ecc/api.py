from __future__ import annotations

from fastapi import FastAPI, HTTPException

from ecc.keygen import generate_keypair
from ecc.presets import PRESETS, teaching_curve
from ecc.trace import TraceLogger


app = FastAPI(title="SecureNote-ECC API", version="1.0.0")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "app": "SecureNote-ECC", "message": "API SecureNote-ECC đang hoạt động"}


@app.get("/curves")
def curves() -> dict:
    return {"presets": list(PRESETS.keys())}


@app.post("/keys/{curve_name}")
def create_key(curve_name: str) -> dict:
    if curve_name not in PRESETS:
        raise HTTPException(status_code=404, detail="không tìm thấy đường cong")
    trace = TraceLogger(max_entries=80)
    keypair = generate_keypair(PRESETS[curve_name](), trace)
    return {"keypair": keypair.export_demo_json(), "trace": trace.entries}
