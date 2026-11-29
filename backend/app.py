"""
backend/app.py

Flask backend + dashboard for the DLP project.

Two jobs:
  1. Own the blacklist and the HMAC key (the "trusted server" in the
     threat model). Exposes a REST API to add/revoke protected files
     and rotate keys.
  2. Serve a live dashboard that shows blocked/allowed events as they
     happen, and a browser-based "upload a file" demo so you can show
     the whole pipeline live in class without needing the grader to
     have filesystem access to your laptop's staging_dir.

Deploy target: Render / Railway / Vercel (per rubric). For the free
tier, SQLite-free in-memory state is fine for a class demo; swap
EVENTS/list for a real DB if you want persistence across restarts.

Run locally:
    pip install flask requests
    python app.py
Then open http://localhost:5000
"""
from __future__ import annotations
import os
import sys
import time
import uuid

import json
from flask import Flask, request, jsonify, render_template

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "core"))
from merkle import fingerprint_bytes, MerkleFingerprint  # type: ignore
from blacklist import Blacklist, generate_key  # type: ignore

APP_DIR = os.path.dirname(__file__)
DATA_DIR = os.path.join(APP_DIR, "..", "blacklist_data")
os.makedirs(DATA_DIR, exist_ok=True)
KEY_PATH = os.path.join(DATA_DIR, "hmac.key")
BLACKLIST_PATH = os.path.join(DATA_DIR, "blacklist.json")
# The server also needs the ORIGINAL plaintext fingerprints (not just the
# HMAC tokens) so it can re-derive the blacklist under a new key during
# rotation. This file lives ONLY on the trusted server, never on an
# endpoint -- an endpoint only ever needs blacklist.json + its own key.
FINGERPRINTS_PATH = os.path.join(DATA_DIR, "original_fingerprints.json")

app = Flask(__name__)

# ---- server-side state (the "trusted server" that owns the key) ----
if os.path.exists(KEY_PATH):
    with open(KEY_PATH, "rb") as f:
        _key = f.read()
else:
    _key = generate_key()
    with open(KEY_PATH, "wb") as f:
        f.write(_key)

blacklist = Blacklist.load(BLACKLIST_PATH, _key)


def _save_original_fingerprints():
    payload = {
        label: {"root": fp.root, "leaves": fp.leaves, "chunk_count": fp.chunk_count, "file_size": fp.file_size}
        for label, fp in _original_fingerprints.items()
    }
    with open(FINGERPRINTS_PATH, "w") as f:
        json.dump(payload, f)


def _load_original_fingerprints():
    if not os.path.exists(FINGERPRINTS_PATH):
        return {}
    with open(FINGERPRINTS_PATH) as f:
        payload = json.load(f)
    return {label: MerkleFingerprint(**data) for label, data in payload.items()}


# Server keeps the ORIGINAL plaintext fingerprints (not just HMAC tokens)
# so it can re-HMAC them under a new key during rotation. This MUST be
# persisted across restarts -- if it were only kept in memory, any
# restart of this process would silently empty it, and the next key
# rotation would wipe the entire blacklist instead of re-deriving it.
_original_fingerprints = _load_original_fingerprints()

EVENTS = []  # in-memory event log for the live dashboard, newest first


def _seed_demo_blacklist():
    """Seed a couple of 'protected IP' files so the demo has something
    to trigger against out of the box."""
    if blacklist.entries:
        return
    # NOTE: content is deliberately VARIED (not one line repeated thousands
    # of times). Perfectly periodic content is an edge case that starves
    # the rolling-hash chunker of entropy -- it then falls back on the
    # max-chunk-size cap almost every time, producing very few, very large
    # chunks, which hurts partial-match resolution on small edits. Real
    # source code is naturally varied like this, so this is also simply
    # more realistic demo data.
    pricing_lines = [f"const px_{i} = base_{i} * risk_{i} + margin_{i};\n".encode() for i in range(2500)]
    token_lines = [f"def issue_token_{i}(user): return sign(user, scope_{i})\n".encode() for i in range(2500)]
    samples = {
        "payments/pricing_engine.js": b"// Acme Corp proprietary pricing engine\n" + b"".join(pricing_lines),
        "auth/token_service.py": b"# Acme Corp internal auth token service\n" + b"".join(token_lines),
    }
    for label, content in samples.items():
        fp = fingerprint_bytes(content)
        _original_fingerprints[label] = fp
        blacklist.add_fingerprint(label, fp)
    blacklist.save(BLACKLIST_PATH)
    _save_original_fingerprints()


_seed_demo_blacklist()


@app.route("/")
def dashboard():
    return render_template(
        "dashboard.html",
        entries=list(blacklist.entries.keys()),
        key_short=_key.hex()[:12],
    )


@app.route("/api/event", methods=["POST"])
def receive_event():
    """Called by the local agent (watcher.py) whenever it makes a
    block/allow decision, so the dashboard updates in real time."""
    data = request.get_json(force=True)
    data["id"] = str(uuid.uuid4())
    data.setdefault("timestamp", time.time())
    EVENTS.insert(0, data)
    del EVENTS[200:]  # cap log size
    return jsonify({"ok": True})


@app.route("/api/events")
def list_events():
    return jsonify(EVENTS[:50])


@app.route("/api/check", methods=["POST"])
def check_upload():
    """
    Browser-based demo endpoint: upload a file straight from the
    dashboard (no local agent needed) and see the Merkle check happen
    server-side. This is what you use for the live in-class demo if
    you don't want to depend on local filesystem access.
    """
    if "file" not in request.files:
        return jsonify({"error": "no file provided"}), 400
    f = request.files["file"]
    data = f.read()
    fp = fingerprint_bytes(data)

    exact = blacklist.exact_match(fp)
    partial_label, score = None, 0.0
    if not exact:
        partial_label, score = blacklist.partial_match(fp, threshold=0.3)

    blocked_as = exact or partial_label
    result = {
        "filename": f.filename,
        "root": fp.root[:16] + "...",
        "chunk_count": fp.chunk_count,
        "file_size": fp.file_size,
        "decision": "BLOCKED" if blocked_as else "ALLOWED",
        "matched_label": blocked_as,
        "match_type": "EXACT" if exact else (f"PARTIAL ({score:.0%})" if blocked_as else None),
        "timestamp": time.time(),
    }
    EVENTS.insert(0, result)
    del EVENTS[200:]
    return jsonify(result)


@app.route("/api/blacklist", methods=["GET"])
def get_blacklist():
    return jsonify(list(blacklist.entries.keys()))


@app.route("/api/blacklist", methods=["POST"])
def add_to_blacklist():
    """Add a new protected file to the blacklist (upload its content)."""
    if "file" not in request.files:
        return jsonify({"error": "no file provided"}), 400
    f = request.files["file"]
    label = request.form.get("label") or f.filename
    data = f.read()
    fp = fingerprint_bytes(data)
    _original_fingerprints[label] = fp
    blacklist.add_fingerprint(label, fp)
    blacklist.save(BLACKLIST_PATH)
    _save_original_fingerprints()
    return jsonify({"ok": True, "label": label, "root": fp.root})


@app.route("/api/blacklist/<path:label>", methods=["DELETE"])
def revoke(label):
    ok = blacklist.revoke(label)
    _original_fingerprints.pop(label, None)
    blacklist.save(BLACKLIST_PATH)
    _save_original_fingerprints()
    return jsonify({"ok": ok})


@app.route("/api/rotate-key", methods=["POST"])
def rotate_key():
    """Key lifecycle demo: rotate the HMAC key and re-derive every
    blacklist token. Any old copy of blacklist.json on a compromised
    endpoint becomes useless the instant this completes."""
    global _key
    new_key = generate_key()
    blacklist.rotate_key(new_key, _original_fingerprints)
    _key = new_key
    with open(KEY_PATH, "wb") as f:
        f.write(_key)
    blacklist.save(BLACKLIST_PATH)
    return jsonify({"ok": True, "new_key_prefix": _key.hex()[:12]})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    # debug=False: debug mode's reloader can import this module TWICE on
    # startup, which can generate the HMAC key and seed the blacklist
    # twice under two different keys -- the blacklist file and the key
    # file end up out of sync, and EXACT matches silently stop working
    # even when the file content is identical. Keep this False unless
    # you're actively editing app.py and want auto-reload.
    app.run(host="0.0.0.0", port=port, debug=False)
