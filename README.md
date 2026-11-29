# Hash-Based Data Loss Prevention (DLP)

**Topic:** Merkle Tree file-integrity + block-level fingerprinting (SHA-256)
**Course:** CS-3002 Information Security — Term Project

A local file-gateway agent watches a staging directory for outbound
files (the step before a USB copy, upload, or email attachment) and
blocks anything that matches — exactly OR partially, after light
editing — a blacklist of protected corporate source code.

## Why Merkle trees instead of a plain file hash?

A single `SHA256(whole_file)` only catches byte-identical copies. One
inserted comment defeats it completely. We instead split each file
into content-defined chunks, hash each chunk (a Merkle leaf), and
build a tree up to one root:

- **Root hash** → fast exact-match lookup (same as before, but now
  robust to re-running the same check many times).
- **Leaf hashes** → similarity / partial-match: if a file shares most
  of its chunks with a blacklisted file, it's flagged even if it's
  been renamed, reformatted, or lightly edited. This is the actual
  point of the assigned topic — see `tests/attack_demos.py` for a
  live, measured before/after of a naive hash vs. this approach.

## Project layout

```
dlp_project/
├── core/
│   ├── merkle.py       # content-defined chunking + Merkle tree + similarity
│   └── blacklist.py    # HMAC-protected blacklist, key gen/rotate/revoke
├── agent/
│   └── watcher.py       # the "local file gateway script" from the brief
├── backend/
│   ├── app.py            # Flask API + dashboard (the trusted server)
│   └── templates/dashboard.html
├── tests/
│   └── attack_demos.py  # 5 attacks, each run naive-vs-hardened
├── staging_dir/          # agent watches this (simulates the employee's folder)
├── outbox/               # files the agent allowed through land here
├── quarantine/           # files the agent blocked land here
├── blacklist_data/       # hmac.key + blacklist.json (generated at runtime)
└── requirements.txt
```

## Quick start (local demo)

```bash
pip install -r requirements.txt

# Terminal 1: the trusted server + dashboard
cd backend && python app.py
# open http://localhost:5000 — it seeds 2 demo "protected" files for you

# Terminal 2: the local gateway agent
cd agent && python watcher.py
# drop files into ../staging_dir and watch the terminal + dashboard
```

Two ways to demo live in class:

1. **Browser-only** — open the dashboard, drag a file onto "Try the
   Gateway". No local agent needed; good for a projector demo.
2. **Realistic** — run `watcher.py` and literally drag files into
   `staging_dir/` from your file manager, so the grader sees the
   actual "employee moving a file" scenario the brief describes.

## Running the attack/security analysis

```bash
cd tests && python attack_demos.py
```

Prints 5 side-by-side naive-vs-hardened comparisons:

| # | Attack | What it shows |
|---|---|---|
| 1 | Append one line | Whole-file hash misses it; chunked Merkle still flags ~60% similarity |
| 2 | Insert 1 byte at file start | Fixed-size blocks: 0% overlap after shift. Content-defined chunking: ~93% — it re-syncs |
| 3 | Timing side-channel | Naive `==` vs `hmac.compare_digest` |
| 4 | Stolen blacklist file | Plain hashes let an attacker self-test files; HMAC tokens don't |
| 5 | Compromised HMAC key | Key rotation invalidates the old key's tokens immediately |

Copy this output straight into your report's "Simulated Attacks &
Countermeasures" section — it's real measured output, not a mockup.

## Deploying the backend (rubric: "Live Cloud Hosting")

The `backend/` folder is a standard Flask app — deploy as-is to
Render, Railway, or similar:

1. Push this repo to GitHub.
2. On Render/Railway: new web service → point at the repo →
   build command `pip install -r requirements.txt` → start command
   `python backend/app.py`.
3. The platform sets `$PORT`; `app.py` already reads it
   (`os.environ.get("PORT", 5000)`).

Note the deployed dashboard runs the **browser-upload demo**
(`/api/check`) for grading — the `watcher.py` agent is meant to run on
a local machine (it watches a real folder), so for the live demo in
class, either run `watcher.py` on your own laptop pointed at your
deployed server's `--server` URL, or just use the browser demo.

## Key lifecycle (rubric requirement)

- **Generation**: `blacklist.generate_key()` — `os.urandom(32)`, a
  fresh 256-bit key per deployment, written once to
  `blacklist_data/hmac.key`.
- **Storage**: file on the trusted server only; never shipped to
  endpoints. In a real deployment this would be an env var or a cloud
  KMS/secrets manager instead of a plain file — call this out as a
  known simplification in your report.
- **Distribution**: only HMAC *tokens* (not the key, not raw hashes)
  are what an endpoint would ever need to see, since matching happens
  server-side in this build (`/api/check`) and the local-agent variant
  stores a *copy* of the key for offline checking — explicitly a
  weaker mode, discussed in the report as a trade-off between offline
  capability and key exposure.
- **Rotation**: `/api/rotate-key` (or `Blacklist.rotate_key()`) —
  re-derives every token under a fresh key from the server's retained
  plaintext fingerprints. Demonstrated in `attack_demos.py` attack 5.
- **Revocation**: `DELETE /api/blacklist/<label>` removes one file's
  entries without touching the rest.

## Threat model (put this in your report, expand on it)

**In scope / defended against:**
- An insider with legitimate access to the staging directory trying to
  exfiltrate a tracked source file, verbatim or lightly modified
  (renamed, reformatted, comments added/removed, small edits).
- An attacker who obtains a copy of the endpoint's blacklist file and
  tries to use it to fingerprint-check files offline (defeated by HMAC).
- An attacker who compromises an old HMAC key (defeated by rotation,
  assuming rotation happens promptly after discovery).

**Explicitly out of scope** (say this plainly in your report — graders
like a precise threat model more than a vague "we stop everything"):
- Encrypted archives, steganography, or re-typing code by hand.
- Screenshots / photos of code, OCR'd and retyped elsewhere.
- A malicious insider with the HMAC key itself (key exfiltration is a
  separate problem from file exfiltration).
- Network-level exfiltration channels that never touch the staging
  directory (e.g. clipboard, screen share) — this is a *file gateway*,
  not a full DLP suite.

## Known simplifications (be upfront about these in your report)

- `watcher.py` polls the directory instead of using OS filesystem
  events (`watchdog`/inotify) — simpler to run anywhere for a demo,
  but a real deployment should use real file-system events for lower
  latency and lower CPU use.
- The in-memory event log in `backend/app.py` resets on server
  restart — fine for a class demo, call out that production would use
  a real database.
- Content-defined chunking here is a teaching-clarity implementation
  of the FastCDC idea (fixed-window Rabin-Karp rolling hash +
  min/max chunk bounds), not the exact algorithm from the FastCDC
  paper — mention this is a deliberate simplification if asked.
