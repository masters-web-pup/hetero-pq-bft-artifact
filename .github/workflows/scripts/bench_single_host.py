#!/usr/bin/env python3
"""Pinned-core single-host liboqs microbenchmark via direct C ABI (ctypes)."""
import argparse, csv, ctypes, os, time
import numpy as np

class OQS_SIG(ctypes.Structure):
    _fields_ = [
        ("method_name", ctypes.c_char_p),
        ("alg_version", ctypes.c_char_p),
        ("claimed_nist_level", ctypes.c_uint8),
        ("euf_cma", ctypes.c_bool),
        ("suf_cma", ctypes.c_bool),
        ("sig_with_ctx_support", ctypes.c_bool),
        ("length_public_key", ctypes.c_size_t),
        ("length_secret_key", ctypes.c_size_t),
        ("length_signature", ctypes.c_size_t),
        ("keypair", ctypes.c_void_p),
        ("sign", ctypes.c_void_p),
        ("sign_with_ctx_str", ctypes.c_void_p),
        ("verify", ctypes.c_void_p),
        ("verify_with_ctx_str", ctypes.c_void_p),
    ]

TARGETS = [
    ("ML-DSA-65",        ["ML-DSA-65"]),
    ("MAYO-3",           ["MAYO-3"]),
    ("FN-DSA-1024",      ["Falcon-padded-1024", "Falcon-1024"]),
    ("FN-DSA-512",       ["Falcon-padded-512", "Falcon-512"]),
    ("SLH-DSA-192f",     ["SLH_DSA_PURE_SHAKE_192F", "SLH_DSA_PURE_SHA2_192F"]),
    ("SLH-DSA-192s",     ["SLH_DSA_PURE_SHAKE_192S", "SLH_DSA_PURE_SHA2_192S"]),
    ("SDitH-L3f",        ["SDitH3-L3-gf2-fast"]),
    ("MQOM-L3f",         ["mqom3_cat3_gf16_fast_ct"]),
    ("SQIsign-p500",     ["SQIsign-p500-27"]),
    ("SNOVA-III-S",      ["SNOVA_III_S_AES", "SNOVA_III_S"]),
]

def load_liboqs(lib_dir):
    lib = ctypes.CDLL(os.path.join(lib_dir, "liboqs.so"))
    lib.OQS_init()
    lib.OQS_SIG_alg_count.restype = ctypes.c_int
    lib.OQS_SIG_alg_identifier.argtypes = [ctypes.c_size_t]
    lib.OQS_SIG_alg_identifier.restype = ctypes.c_char_p
    lib.OQS_SIG_alg_is_enabled.argtypes = [ctypes.c_char_p]
    lib.OQS_SIG_alg_is_enabled.restype = ctypes.c_int
    lib.OQS_SIG_new.argtypes = [ctypes.c_char_p]
    lib.OQS_SIG_new.restype = ctypes.POINTER(OQS_SIG)
    lib.OQS_SIG_free.argtypes = [ctypes.POINTER(OQS_SIG)]
    lib.OQS_SIG_keypair.argtypes = [ctypes.POINTER(OQS_SIG), ctypes.c_char_p, ctypes.c_char_p]
    lib.OQS_SIG_sign.argtypes = [ctypes.POINTER(OQS_SIG), ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t),
                                 ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
    lib.OQS_SIG_verify.argtypes = [ctypes.POINTER(OQS_SIG), ctypes.c_char_p, ctypes.c_size_t,
                                   ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
    enabled = set()
    for i in range(lib.OQS_SIG_alg_count()):
        name = lib.OQS_SIG_alg_identifier(i)
        if lib.OQS_SIG_alg_is_enabled(name):
            enabled.add(name.decode())
    return lib, enabled

def bench_alg(lib, alg_name, trials):
    sig = lib.OQS_SIG_new(alg_name.encode())
    pk_len, sk_len, sig_max = sig.contents.length_public_key, sig.contents.length_secret_key, sig.contents.length_signature
    pk, sk, sbuf = ctypes.create_string_buffer(pk_len), ctypes.create_string_buffer(sk_len), ctypes.create_string_buffer(sig_max)
    assert lib.OQS_SIG_keypair(sig, pk, sk) == 0
    msg = b"HETERO-PQ-BFT-VIEW-1-PHASE-PREPARE-DIGEST-" + b"A" * 22
    slen = ctypes.c_size_t(sig_max)
    # Warm-up (10 iterations)
    for _ in range(10):
        assert lib.OQS_SIG_sign(sig, sbuf, ctypes.byref(slen), msg, len(msg), sk) == 0
        assert lib.OQS_SIG_verify(sig, msg, len(msg), sbuf, slen.value, pk) == 0
    t_sign, t_ver, sig_sizes = [], [], []
    for _ in range(trials):
        t0 = time.perf_counter_ns()
        rc = lib.OQS_SIG_sign(sig, sbuf, ctypes.byref(slen), msg, len(msg), sk)
        t1 = time.perf_counter_ns()
        assert rc == 0
        sig_sizes.append(slen.value)
        t2 = time.perf_counter_ns()
        rc2 = lib.OQS_SIG_verify(sig, msg, len(msg), sbuf, slen.value, pk)
        t3 = time.perf_counter_ns()
        assert rc2 == 0
        t_sign.append((t1 - t0) / 1e6)
        t_ver.append((t3 - t2) / 1e6)
    lib.OQS_SIG_free(sig)
    s, v = np.array(t_sign), np.array(t_ver)
    return {
        "pk_bytes": pk_len, "sig_bytes": int(np.median(sig_sizes)),
        "sign_med": np.median(s), "sign_iqr": np.percentile(s, 75) - np.percentile(s, 25),
        "sign_p95": np.percentile(s, 95), "sign_cv": 100.0 * np.std(s, ddof=1) / np.mean(s),
        "ver_med": np.median(v), "ver_p95": np.percentile(v, 95),
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib-dir", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--trials", type=int, default=300)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    lib, enabled = load_liboqs(args.lib_dir)
    rows = []
    for label, cands in TARGETS:
        match = next((c for c in cands if c in enabled), None)
        if not match:
            print(f"[{args.version}] SKIP {label} (not enabled)")
            continue
        n = 100 if "192s" in label else args.trials
        m = bench_alg(lib, match, n)
        m.update({"version": args.version, "label": label, "oqs_id": match, "trials": n})
        rows.append(m)
        print(f"[{args.version}] {label:12s} ({match}): PK={m['pk_bytes']} Sig={m['sig_bytes']} "
              f"Sign={m['sign_med']:.3f}ms (CV={m['sign_cv']:.1f}%) Ver={m['ver_med']:.3f}ms")
    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)

if __name__ == "__main__":
    main()
