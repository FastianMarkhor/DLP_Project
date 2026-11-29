"""
tests/attack_demos.py

Rubric section 5 ("Security Evaluation & Analysis") wants:
  - Attack surface mapping
  - Simulated attacks paired with implemented mitigations
  - Security vs usability trade-off analysis

This script runs each attack scenario TWICE: once against a
deliberately naive/broken implementation, and once against the real
hardened implementation in core/, so you can show the grader a
concrete before/after. Use the printed output as the raw material for
your technical report's security analysis section.

Run: python3 attack_demos.py
"""
import hashlib
import sys
import os
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "core"))
from merkle import fingerprint_bytes, _rolling_hash_chunks  # type: ignore
from blacklist import Blacklist, generate_key  # type: ignore


def banner(title):
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


# ---------------------------------------------------------------------
# ATTACK 1: Trivial edit defeats a naive whole-file hash
# ---------------------------------------------------------------------
def attack_1_whole_file_hash_vs_chunked():
    banner("ATTACK 1: Insider adds one line to evade detection")
    original = b"// Acme proprietary billing engine\n" + b"charge(user, amount)\n" * 3000

    edited = original + b"// nothing to see here\n"

    naive_orig = hashlib.sha256(original).hexdigest()
    naive_edited = hashlib.sha256(edited).hexdigest()
    print(f"[NAIVE whole-file SHA-256]  original={naive_orig[:12]}...  edited={naive_edited[:12]}...")
    print(f"[NAIVE] match? {naive_orig == naive_edited}  <-- a single appended line fully evades a naive hash blacklist")

    fp_orig = fingerprint_bytes(original)
    fp_edited = fingerprint_bytes(edited)
    sim = fp_orig.similarity(fp_edited)
    print(f"[MERKLE chunked]  similarity={sim:.0%}  <-- still flagged as the same file (above any sane threshold)")


# ---------------------------------------------------------------------
# ATTACK 2: Fixed-size blocks vs content-defined chunking
# ---------------------------------------------------------------------
def attack_2_fixed_blocks_vs_cdc():
    banner("ATTACK 2: Insider inserts 1 byte at the START of the file")
    # Non-periodic content: highly repetitive text can accidentally
    # make fixed-size blocks realign by coincidence, which muddies the
    # demo. Varying the line number keeps content realistic (like real
    # source) while avoiding that artifact.
    original = b"import acme_core\n" + b"".join(
        f"def step_{i}(): return acme_core.run({i})\n".encode() for i in range(3000)
    )
    shifted = b"X" + original  # single byte inserted at the very start

    def fixed_size_chunks(data, size=4096):
        return [data[i:i+size] for i in range(0, len(data), size)]

    fixed_orig = [hashlib.sha256(c).hexdigest() for c in fixed_size_chunks(original)]
    fixed_shift = [hashlib.sha256(c).hexdigest() for c in fixed_size_chunks(shifted)]
    overlap_fixed = len(set(fixed_orig) & set(fixed_shift)) / len(set(fixed_orig) | set(fixed_shift))
    print(f"[NAIVE fixed-size blocks] overlap after 1-byte insert at start: {overlap_fixed:.0%}  <-- catastrophic: every block shifts")

    fp_orig = fingerprint_bytes(original)
    fp_shift = fingerprint_bytes(shifted)
    print(f"[Content-defined chunking] similarity after 1-byte insert: {fp_orig.similarity(fp_shift):.0%}  <-- re-syncs after a few bytes")


# ---------------------------------------------------------------------
# ATTACK 3: Timing side-channel on blacklist comparison
# ---------------------------------------------------------------------
def attack_3_timing_side_channel():
    banner("ATTACK 3: Timing side-channel in hash comparison")

    def naive_compare(a, b):
        return a == b  # Python's == on strings short-circuits on first mismatch

    secret = "a" * 64

    def time_compare(fn, guess, rounds=20000):
        start = time.perf_counter()
        for _ in range(rounds):
            fn(secret, guess)
        return time.perf_counter() - start

    close_guess = "a" * 63 + "b"  # differs only in the LAST character
    far_guess = "b" + "a" * 63  # differs in the FIRST character

    # Average several trials -- a single microbenchmark in a
    # high-level interpreted language is noisy (GC, branch prediction,
    # OS scheduling), so take the median of several runs for a fairer
    # picture rather than trusting one sample.
    import statistics as stats
    close_times = [time_compare(naive_compare, close_guess, rounds=5000) for _ in range(7)]
    far_times = [time_compare(naive_compare, far_guess, rounds=5000) for _ in range(7)]
    print(f"[NAIVE ==]  median time vs late mismatch: {stats.median(close_times)*1e6:.1f}us"
          f"   median time vs early mismatch: {stats.median(far_times)*1e6:.1f}us")
    print("  -> in C/low-level code this gap is large and reliable enough to binary-search a")
    print("     secret hash byte by byte over the network. In pure Python the interpreter's own")
    print("     overhead often swamps the few-nanosecond difference in a single run (note the")
    print("     noise above) -- which is itself the point: a REAL attacker runs this over")
    print("     thousands of network requests and averages out that noise statistically, so")
    print("     'the difference is small/noisy in one run' is not a reason to skip the fix.")

    import hmac as hmac_mod
    safe_close = [time_compare(lambda a, b: hmac_mod.compare_digest(a, b), close_guess, rounds=5000) for _ in range(7)]
    safe_far = [time_compare(lambda a, b: hmac_mod.compare_digest(a, b), far_guess, rounds=5000) for _ in range(7)]
    print(f"[hmac.compare_digest]  median time vs late mismatch: {stats.median(safe_close)*1e6:.1f}us"
          f"   median time vs early mismatch: {stats.median(safe_far)*1e6:.1f}us")
    print("  -> compare_digest always walks the FULL length regardless of where the mismatch is,")
    print("     by design -- that's the actual guarantee, independent of what any one timing")
    print("     sample happens to show. (blacklist.py's exact_match() uses it exclusively.)")


# ---------------------------------------------------------------------
# ATTACK 4: Blacklist theft -- plaintext hashes vs HMAC tokens
# ---------------------------------------------------------------------
def attack_4_stolen_blacklist():
    banner("ATTACK 4: Attacker steals the blacklist file from the endpoint")
    secret_file = b"// Acme proprietary payroll algorithm\n" + b"compute_salary(e)\n" * 3000
    fp = fingerprint_bytes(secret_file)

    print("[NAIVE] If the blacklist stored raw hashes:")
    print(f"   stolen_entry = {fp.root[:16]}...")
    print("   Attacker can now hash ANY file locally and check for a match themselves --")
    print("   silently confirming which of their files are 'interesting' without ever touching the gateway.")

    key = generate_key()
    bl = Blacklist(key)
    bl.add_fingerprint("payroll_engine.py", fp)
    stolen_token = bl.entries["payroll_engine.py"].root_token
    print(f"\n[HARDENED] Stolen blacklist instead contains: {stolen_token[:16]}...")
    print("   This is HMAC(key, root). Without the key (kept only on the trusted server),")
    print("   the attacker cannot test candidate files against it at all.")


# ---------------------------------------------------------------------
# ATTACK 5: Key compromise -- does rotation actually help?
# ---------------------------------------------------------------------
def attack_5_key_rotation():
    banner("ATTACK 5: HMAC key is compromised -- does rotation neutralize it?")
    secret_file = b"// Acme proprietary pricing model\n" + b"price(sku)\n" * 3000
    fp = fingerprint_bytes(secret_file)

    old_key = generate_key()
    bl = Blacklist(old_key)
    bl.add_fingerprint("pricing.py", fp)
    stolen_old_token = bl.entries["pricing.py"].root_token
    print(f"Attacker steals old key + sees token: {stolen_old_token[:16]}...")

    new_key = generate_key()
    bl.rotate_key(new_key, {"pricing.py": fp})
    new_token = bl.entries["pricing.py"].root_token
    print(f"After rotation, live token becomes:   {new_token[:16]}...")
    print(f"Attacker's stolen (old-key) token still works? {stolen_old_token == new_token}  <-- should be False")


if __name__ == "__main__":
    attack_1_whole_file_hash_vs_chunked()
    attack_2_fixed_blocks_vs_cdc()
    attack_3_timing_side_channel()
    attack_4_stolen_blacklist()
    attack_5_key_rotation()
    print("\n" + "=" * 72)
    print("All attack demos complete. Paste this output (or re-run and screenshot)")
    print("into the 'Simulated Attacks & Countermeasures' section of your report.")
    print("=" * 72)
