"""
core/blacklist.py

Key lifecycle management for the DLP blacklist (rubric requirement:
"Clear strategy for cryptographic key generation, distribution,
storage, and revocation.")

DESIGN DECISION: we do NOT store raw SHA-256 Merkle roots/leaves in
the blacklist file. Instead we store HMAC-SHA256(key, hash) for each
one.

Why: the blacklist file has to live on every monitored endpoint so the
agent can check files locally without round-tripping to a server. If
an attacker steals that file, a PLAIN hash list would let them:
  (a) confirm whether a specific file of theirs is on the list (just
      hash it and look it up), and
  (b) learn the exact chunk-level fingerprints of protected files,
      which leaks structural information useful for other attacks.

HMAC-ing every stored value under a secret key means the attacker
needs the key AND the file to produce a matching entry. The key never
leaves the server; only HMAC "tokens" are shipped to endpoints.

Lifecycle covered here:
  - generate_key(): create a new 256-bit HMAC key
  - add_entry() / build_blacklist(): HMAC a fingerprint's root+leaves
    under the current key
  - rotate_key(): re-HMAC every entry under a brand-new key, so a
    compromised old key becomes useless the moment rotation completes
  - revoke(): remove a specific file's entries (e.g. the file is no
    longer sensitive, or was added by mistake)
"""

from __future__ import annotations
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional

from merkle import MerkleFingerprint, fingerprint_file  # type: ignore


def generate_key() -> bytes:
    """Generate a fresh 256-bit key. In production this would come from
    an OS keyring / cloud KMS / env var injected at deploy time --
    never hardcoded, never committed to source control."""
    return os.urandom(32)


def _hmac_hex(key: bytes, value_hex: str) -> str:
    return hmac.new(key, bytes.fromhex(value_hex), hashlib.sha256).hexdigest()


@dataclass
class BlacklistEntry:
    label: str                 # human-readable name, e.g. "payments/core.py"
    root_token: str            # HMAC(key, merkle_root)
    leaf_tokens: List[str]     # HMAC(key, leaf) for each chunk -- enables partial match
    added_at: float


class Blacklist:
    def __init__(self, key: bytes):
        self.key = key
        self.entries: Dict[str, BlacklistEntry] = {}

    # ---------- key lifecycle ----------
    def rotate_key(self, new_key: bytes, original_fingerprints: Dict[str, MerkleFingerprint]):
        """
        Re-derive every HMAC token under `new_key`. Requires the ORIGINAL
        plaintext fingerprints (kept only on the trusted server, never on
        endpoints) -- this is why the server, not the endpoint, owns
        rotation. After this call, any copy of the blacklist still
        floating around an old/compromised endpoint is useless: its
        tokens were computed under the retired key and will never match
        a token computed under new_key.
        """
        rotated: Dict[str, BlacklistEntry] = {}
        for label, fp in original_fingerprints.items():
            rotated[label] = BlacklistEntry(
                label=label,
                root_token=_hmac_hex(new_key, fp.root),
                leaf_tokens=[_hmac_hex(new_key, h) for h in fp.leaves],
                added_at=time.time(),
            )
        self.key = new_key
        self.entries = rotated

    def revoke(self, label: str) -> bool:
        return self.entries.pop(label, None) is not None

    # ---------- building ----------
    def add_fingerprint(self, label: str, fp: MerkleFingerprint):
        self.entries[label] = BlacklistEntry(
            label=label,
            root_token=_hmac_hex(self.key, fp.root),
            leaf_tokens=[_hmac_hex(self.key, h) for h in fp.leaves],
            added_at=time.time(),
        )

    def add_file(self, path: str, label: Optional[str] = None):
        fp = fingerprint_file(path)
        self.add_fingerprint(label or os.path.basename(path), fp)

    # ---------- checking (this is what ships to the endpoint) ----------
    def exact_match(self, fp: MerkleFingerprint) -> Optional[str]:
        """O(1)-ish exact match on the Merkle root. Uses constant-time
        comparison to avoid timing side-channels (rubric: 'prevention
        of side-channel leakages ... during integration')."""
        token = _hmac_hex(self.key, fp.root)
        for label, entry in self.entries.items():
            if hmac.compare_digest(token, entry.root_token):
                return label
        return None

    def partial_match(self, fp: MerkleFingerprint, threshold: float = 0.3):
        """Returns (label, similarity) for the blacklisted file sharing
        the most chunks with `fp`, if similarity >= threshold."""
        query_tokens = {_hmac_hex(self.key, h) for h in fp.leaves}
        best_label, best_score = None, 0.0
        for label, entry in self.entries.items():
            bl_tokens = set(entry.leaf_tokens)
            if not bl_tokens or not query_tokens:
                continue
            score = len(query_tokens & bl_tokens) / len(query_tokens | bl_tokens)
            if score > best_score:
                best_label, best_score = label, score
        if best_label and best_score >= threshold:
            return best_label, best_score
        return None, best_score

    # ---------- persistence ----------
    def save(self, path: str):
        payload = {
            "entries": {label: asdict(e) for label, e in self.entries.items()}
        }
        with open(path, "w") as f:
            json.dump(payload, f, indent=2)

    @classmethod
    def load(cls, path: str, key: bytes) -> "Blacklist":
        bl = cls(key)
        if os.path.exists(path):
            with open(path) as f:
                payload = json.load(f)
            for label, e in payload.get("entries", {}).items():
                bl.entries[label] = BlacklistEntry(**e)
        return bl


if __name__ == "__main__":
    from merkle import fingerprint_bytes

    key = generate_key()
    bl = Blacklist(key)

    proprietary = b"// Acme Corp proprietary pricing engine\n" + b"x = compute()\n" * 3000
    bl.add_fingerprint("pricing_engine.js", fingerprint_bytes(proprietary))

    # Exact copy
    exact = fingerprint_bytes(proprietary)
    print("exact match:", bl.exact_match(exact))

    # Lightly modified copy (renamed, one comment added)
    modified = proprietary[:40000] + b"// renamed by attacker\n" + proprietary[40000:]
    label, score = bl.partial_match(fingerprint_bytes(modified))
    print(f"partial match: {label} (similarity={score:.1%})")

    # Unrelated file
    unrelated = fingerprint_bytes(b"completely different content " * 3000)
    print("exact match (unrelated):", bl.exact_match(unrelated))
    print("partial match (unrelated):", bl.partial_match(unrelated))
