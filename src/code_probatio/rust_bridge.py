"""Subprocess boundary for the Pure Safe Rust code-probatio-worker binary."""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404
from pathlib import Path
from typing import Any

from code_probatio.contracts import (
    MAX_JSON_DEPTH,
    MAX_STDIN_BYTES,
    canonical_json,
    guard_json_depth,
    has_bidi_or_nul,
)


def find_worker_binary() -> Path | None:
    """Locate the compiled code-probatio-worker binary if present."""
    pkg_dir = Path(__file__).resolve().parent
    candidates = [
        pkg_dir / "_bin" / "code-probatio-worker",
        pkg_dir.parent.parent / "rust" / "target" / "release" / "code-probatio-worker",
        pkg_dir.parent.parent / "rust" / "target" / "debug" / "code-probatio-worker",
    ]
    for path in candidates:
        if path.is_file():
            return path
    which = shutil.which("code-probatio-worker")
    return Path(which) if which else None


def _guard_obj_no_bidi(obj: Any) -> None:
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if has_bidi_or_nul(cur):
                raise ValueError("REJECTED_BIDI_OR_NUL in worker payload")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)


def call_rust_worker(
    payload: dict[str, Any],
    *,
    timeout: float = 15.0,
) -> dict[str, Any] | None:
    """Invoke code-probatio-worker with shell=False, <= 4 MiB pipe, and explicit timeout."""
    guard_json_depth(payload, max_depth=MAX_JSON_DEPTH)
    _guard_obj_no_bidi(payload)
    serialized = canonical_json(payload)
    raw = serialized.encode("utf-8")
    if len(raw) > MAX_STDIN_BYTES:
        raise ValueError(f"PAYLOAD_TOO_LARGE: {len(raw)} > {MAX_STDIN_BYTES}")
    worker = find_worker_binary()
    if worker is None:
        return None
    if payload.get("cmd") == "ping" and len(payload) == 1:
        proc = subprocess.run(
            [str(worker)],
            input=raw,
            capture_output=True,
            timeout=timeout,
            check=False,
        )  # nosec B603
    else:
        proc = subprocess.run(
            [str(worker)],
            input=raw,
            capture_output=True,
            timeout=timeout,
            check=False,
        )  # nosec B603
    if proc.returncode != 0 or not proc.stdout:
        return None
    decoded = json.loads(proc.stdout.decode("utf-8"))
    if not isinstance(decoded, dict):
        return None
    if not decoded.get("ok"):
        err_msg = str(decoded.get("error", "RUST_WORKER_ERROR"))
        raise ValueError(err_msg)
    result = decoded.get("result")
    return result if isinstance(result, dict) else None
