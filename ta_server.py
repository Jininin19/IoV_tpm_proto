from __future__ import annotations

import json
from typing import Any

import requests
from flask import Flask, jsonify, request

from config import HTTP_TIMEOUT, ISSUER_URL, RSU_URL, TA_HOST, TA_PORT
from crypto_utils import (
    build_member_public_key,
    build_revocation_tag,
    build_trace_reference,
    decrypt_revocation_trapdoor,
    open_trace_handle,
)
from state_store import JsonLogger, JsonStore

app = Flask(__name__)
store = JsonStore()
logger = JsonLogger()


def _load_latest_event(event_id: str) -> dict[str, Any] | None:
    candidate_paths = [
        logger.base_dir / "rsu" / "strong_auth_events.jsonl",
        store.base_dir / "rsu" / "strong_auth_events.jsonl",
    ]
    for path in candidate_paths:
        if not path.exists():
            continue
        for line in reversed(path.read_text(encoding="utf-8").splitlines()):
            record = json.loads(line)
            if record.get("event_id") == event_id:
                return record
    return None


@app.post("/trace-and-revoke")
def trace_and_revoke() -> tuple[Any, int]:
    body = request.get_json(force=True)
    event_id = body.get("event_id")
    if not event_id:
        return jsonify({"ok": False, "reason": "missing-event-id"}), 400

    event = _load_latest_event(event_id)
    if not event:
        return jsonify({"ok": False, "reason": "event-not-found"}), 404

    f_secret = open_trace_handle(event["trace_handle"])
    member_public_key = build_member_public_key(f_secret)
    trace_reference = build_trace_reference(member_public_key)
    issuer_resp = requests.get(f"{ISSUER_URL}/member/resolve/{trace_reference}", timeout=HTTP_TIMEOUT)
    issuer_resp.raise_for_status()
    member = issuer_resp.json()["member"]

    k_secret = decrypt_revocation_trapdoor(member["revocation_trapdoor"])
    runtime_resp = requests.get(f"{RSU_URL}/admin/runtime-state", timeout=HTTP_TIMEOUT)
    runtime_resp.raise_for_status()
    runtime_state = runtime_resp.json()
    new_version = int(runtime_state["version"]) + 1
    auth_cycle = int(runtime_state["auth_cycle"])
    new_tag = build_revocation_tag(new_version, event["domain"], k_secret)

    revoke_resp = requests.post(
        f"{RSU_URL}/admin/revoke",
        json={
            "event_id": event_id,
            "version": new_version,
            "revocation_tag": new_tag,
            "member_id": member["member_id"],
            "trace_reference": trace_reference,
        },
        timeout=HTTP_TIMEOUT,
    )
    revoke_resp.raise_for_status()

    logger.append(
        {
            "event": "trace-and-revoke",
            "event_id": event_id,
            "member_id": member["member_id"],
            "trace_reference": trace_reference,
            "member_public_key": member_public_key,
            "version": new_version,
            "auth_cycle": auth_cycle,
        },
        "ta",
        "trace_revoke.jsonl",
    )
    return (
        jsonify(
            {
                "ok": True,
                "member_id": member["member_id"],
                "trace_reference": trace_reference,
                "member_public_key": member_public_key,
                "revocation_tag": new_tag,
                "version": new_version,
                "auth_cycle": auth_cycle,
            }
        ),
        200,
    )


if __name__ == "__main__":
    app.run(host=TA_HOST, port=TA_PORT, debug=False)
