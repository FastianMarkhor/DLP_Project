"""
agent/watcher.py

The "local file gateway script" from the project scenario: watches an
employee's staging directory. Whenever a file appears (about to be
copied to a USB drive, uploaded, emailed, etc.), it is fingerprinted
and checked against the blacklist BEFORE being allowed into the
outbox directory. A blocked file is quarantined and logged, with the
server notified over HTTP so it shows up on the live dashboard.

Run:
    python watcher.py --staging ../staging_dir --outbox ../outbox \
                       --blacklist ../blacklist_data/blacklist.json \
                       --key-file ../blacklist_data/hmac.key \
                       --server http://localhost:5000

Demo flow for the live presentation:
  1. Start backend/app.py (owns the blacklist + key, shows the dashboard).
  2. Start this watcher pointed at a local staging_dir.
  3. Drop a protected source file (or a lightly edited copy of one)
     into staging_dir and watch it get blocked in real time, both in
     this terminal and on the dashboard.
  4. Drop an unrelated file and watch it pass through to outbox/.
"""
from __future__ import annotations
import argparse
import os
import shutil
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "core"))
from merkle import fingerprint_file  # type: ignore
from blacklist import Blacklist, generate_key  # type: ignore

try:
    import requests
except ImportError:
    requests = None

POLL_INTERVAL = 1.0  # seconds; a real deployment would use OS-level
                      # filesystem events (watchdog / inotify) instead
                      # of polling -- polling is used here only to keep
                      # the demo dependency-free and easy to run anywhere.


def load_or_create_key(key_path: str) -> bytes:
    if os.path.exists(key_path):
        with open(key_path, "rb") as f:
            return f.read()
    key = generate_key()
    os.makedirs(os.path.dirname(key_path), exist_ok=True)
    with open(key_path, "wb") as f:
        f.write(key)
    print(f"[agent] generated new HMAC key at {key_path}")
    return key


def notify_server(server: str, event: dict):
    if not requests or not server:
        return
    try:
        requests.post(f"{server}/api/event", json=event, timeout=2)
    except Exception as e:
        print(f"[agent] warning: could not reach dashboard server: {e}")


def process_file(path: str, bl: Blacklist, outbox: str, quarantine: str, server: str):
    filename = os.path.basename(path)
    try:
        fp = fingerprint_file(path)
    except Exception as e:
        print(f"[agent] could not read {filename}: {e}")
        return

    exact = bl.exact_match(fp)
    partial_label, score = None, 0.0
    if not exact:
        partial_label, score = bl.partial_match(fp, threshold=0.3)

    blocked_as = exact or partial_label
    event = {
        "filename": filename,
        "root": fp.root,
        "chunk_count": fp.chunk_count,
        "file_size": fp.file_size,
        "timestamp": time.time(),
    }

    if blocked_as:
        match_type = "EXACT" if exact else f"PARTIAL ({score:.0%} similar)"
        print(f"[agent] BLOCKED '{filename}' -> matches blacklisted '{blocked_as}' [{match_type}]")
        os.makedirs(quarantine, exist_ok=True)
        shutil.move(path, os.path.join(quarantine, filename))
        event.update({"decision": "BLOCKED", "matched_label": blocked_as, "match_type": match_type})
    else:
        print(f"[agent] ALLOWED '{filename}' (no blacklist match)")
        os.makedirs(outbox, exist_ok=True)
        shutil.move(path, os.path.join(outbox, filename))
        event.update({"decision": "ALLOWED"})

    notify_server(server, event)


def watch(staging: str, outbox: str, quarantine: str, bl: Blacklist, server: str):
    os.makedirs(staging, exist_ok=True)
    seen = set(os.listdir(staging))
    print(f"[agent] watching '{staging}' ({len(bl.entries)} blacklist entries loaded)")
    while True:
        try:
            current = set(os.listdir(staging))
        except FileNotFoundError:
            current = set()
        new_files = current - seen
        for name in sorted(new_files):
            full = os.path.join(staging, name)
            if os.path.isfile(full):
                # Small delay + size-stability check to avoid reading a
                # file that's still being written (a cheap TOCTOU guard).
                size1 = os.path.getsize(full)
                time.sleep(0.3)
                if os.path.exists(full) and os.path.getsize(full) == size1:
                    process_file(full, bl, outbox, quarantine, server)
        seen = current - new_files  # files we just moved won't reappear
        seen |= set(os.listdir(staging)) if os.path.exists(staging) else set()
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="DLP local file gateway agent")
    ap.add_argument("--staging", default="../staging_dir")
    ap.add_argument("--outbox", default="../outbox")
    ap.add_argument("--quarantine", default="../quarantine")
    ap.add_argument("--blacklist", default="../blacklist_data/blacklist.json")
    ap.add_argument("--key-file", default="../blacklist_data/hmac.key")
    ap.add_argument("--server", default="http://localhost:5000")
    args = ap.parse_args()

    key = load_or_create_key(args.key_file)
    bl = Blacklist.load(args.blacklist, key)
    try:
        watch(args.staging, args.outbox, args.quarantine, bl, args.server)
    except KeyboardInterrupt:
        print("\n[agent] stopped")
