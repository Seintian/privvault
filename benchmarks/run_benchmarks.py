"""Comprehensive benchmark suite covering all privvault modules and submodules.

Run with:
    uv run python benchmarks/run_benchmarks.py
    uv run python benchmarks/run_benchmarks.py --quick
    uv run python benchmarks/run_benchmarks.py --json
"""

from __future__ import annotations

import argparse
import io
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from privvault.file_format import (
    decrypt_file_in_place,
    derive_file_subkey,
    encrypt_file_in_place,
    verify_encrypted_file,
)
from privvault.manifest import (
    create_manifest,
    generate_dek,
    read_manifest,
    unwrap_dek_with_recovery_key,
    verify_manifest_hmac,
    with_rotated_recovery_key,
    write_manifest_atomic,
)
from privvault.path_safety import (
    normalize_relative_path,
    validate_safe_filename,
    walk_vault_regular_files,
)
from privvault.recovery import generate_recovery_key, parse_recovery_key
from privvault.secret import SecretBytes
from privvault.state import PasswordCredential, UninitializedDir
from privvault.strategies.cipher import Aes256GcmChunkCipher
from privvault.strategies.execution import (
    ExecutionStrategy,
    ParallelThreadExecutor,
    SequentialExecutor,
)
from privvault.strategies.kdf import Argon2idStrategy, Argon2Params, HkdfRecoveryStrategy
from privvault.strategies.naming import ObfuscatedNamingStrategy, SuffixNamingStrategy


@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    """Single benchmark measurement."""

    module: str
    name: str
    iterations: int
    median_ms: float
    throughput_label: str


def _time_fn(fn: Callable[[], None], *, repeats: int) -> float:
    samples: list[float] = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(samples)


def bench_secret(quick: bool) -> BenchmarkResult:
    n = 5_000 if quick else 25_000
    raw = os.urandom(32)

    def _run() -> None:
        for _ in range(n):
            with SecretBytes(raw) as s:
                _ = s.view()

    ms = _time_fn(_run, repeats=3)
    ops_s = n / (ms / 1000.0)
    return BenchmarkResult("secret", "SecretBytes alloc+view+zeroize", n, ms, f"{ops_s:,.0f} ops/s")


def bench_recovery(quick: bool) -> BenchmarkResult:
    n = 500 if quick else 2_000

    def _run() -> None:
        for _ in range(n):
            raw, formatted = generate_recovery_key()
            raw.zeroize()
            with parse_recovery_key(formatted):
                pass

    ms = _time_fn(_run, repeats=3)
    ops_s = n / (ms / 1000.0)
    return BenchmarkResult("recovery", "generate+parse+checksum", n, ms, f"{ops_s:,.0f} ops/s")


def bench_path_safety(quick: bool) -> list[BenchmarkResult]:
    n = 5_000 if quick else 25_000

    def _validate() -> None:
        for _ in range(n):
            validate_safe_filename("quarterly_report_2026.pdf")
            normalize_relative_path("finance\\2026\\q4\\quarterly_report_2026.pdf")

    ms_val = _time_fn(_validate, repeats=3)
    ops_s = (n * 2) / (ms_val / 1000.0)

    file_count = 150 if quick else 600
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for d in range(10):
            sub = root / f"dir_{d:02d}"
            sub.mkdir()
            for f in range(file_count // 10):
                (sub / f"file_{f:03d}.txt").write_bytes(b"x")

        def _walk() -> None:
            _ = list(walk_vault_regular_files(root))

        ms_walk = _time_fn(_walk, repeats=3)
    walk_rate = file_count / (ms_walk / 1000.0)
    return [
        BenchmarkResult("path_safety", "validate+normalize", n * 2, ms_val, f"{ops_s:,.0f} ops/s"),
        BenchmarkResult(
            "path_safety",
            f"walk_vault ({file_count} files)",
            file_count,
            ms_walk,
            f"{walk_rate:,.0f} files/s",
        ),
    ]


def bench_naming(quick: bool) -> BenchmarkResult:
    n = 2_000 if quick else 10_000
    obf = ObfuscatedNamingStrategy()
    suf = SuffixNamingStrategy()

    def _run() -> None:
        for _ in range(n):
            e1 = obf.encrypted_name("document.txt")
            obf.resolve_decrypted_name(e1, "document.txt")
            e2 = suf.encrypted_name("document.txt")
            suf.resolve_decrypted_name(e2, "document.txt")

    ms = _time_fn(_run, repeats=3)
    ops_s = (n * 2) / (ms / 1000.0)
    return BenchmarkResult(
        "strategies.naming", "obfuscated+suffix", n * 2, ms, f"{ops_s:,.0f} ops/s"
    )


def bench_kdf(quick: bool) -> list[BenchmarkResult]:
    results: list[BenchmarkResult] = []
    salt = os.urandom(16)
    rec_raw = os.urandom(32)

    hkdf = HkdfRecoveryStrategy()
    n_hkdf = 200 if quick else 1_000

    def _hkdf() -> None:
        for _ in range(n_hkdf):
            with hkdf.derive_kek(rec_raw, salt):
                pass

    ms_hkdf = _time_fn(_hkdf, repeats=3)
    results.append(
        BenchmarkResult(
            "strategies.kdf",
            "HkdfRecoveryStrategy",
            n_hkdf,
            ms_hkdf,
            f"{n_hkdf / (ms_hkdf / 1000.0):,.0f} ops/s",
        )
    )

    # Production Argon2id (64 MiB, 3 iterations, 4 lanes)
    prod_argon = Argon2idStrategy()

    def _argon() -> None:
        with prod_argon.derive_kek(b"BenchmarkPassphrase!2026", salt):
            pass

    ms_argon = _time_fn(_argon, repeats=1 if quick else 3)
    results.append(
        BenchmarkResult(
            "strategies.kdf",
            "Argon2id (64MiB/3t/4p)",
            1,
            ms_argon,
            f"{ms_argon:.1f} ms/op",
        )
    )
    return results


def bench_cipher(quick: bool) -> list[BenchmarkResult]:
    size_mib = 8 if quick else 32
    payload = os.urandom(size_mib * 1024 * 1024)
    key = os.urandom(32)
    header_hash = os.urandom(32)
    base_nonce = os.urandom(12)
    chunk_sizes = [64 * 1024] if quick else [64 * 1024, 256 * 1024, 1024 * 1024]
    results: list[BenchmarkResult] = []

    for csize in chunk_sizes:
        cipher = Aes256GcmChunkCipher(chunk_size=csize)
        enc_buf = io.BytesIO()

        def _enc(c: Aes256GcmChunkCipher = cipher, buf: io.BytesIO = enc_buf) -> None:
            buf.seek(0)
            buf.truncate(0)
            c.encrypt_stream(io.BytesIO(payload), buf, key, header_hash, base_nonce)

        ms_enc = _time_fn(_enc, repeats=3)
        ct_bytes = enc_buf.getvalue()

        def _dec(c: Aes256GcmChunkCipher = cipher, ct: bytes = ct_bytes) -> None:
            c.decrypt_stream(io.BytesIO(ct), io.BytesIO(), key, header_hash, base_nonce)

        ms_dec = _time_fn(_dec, repeats=3)

        def _ver(c: Aes256GcmChunkCipher = cipher, ct: bytes = ct_bytes) -> None:
            c.decrypt_stream(io.BytesIO(ct), None, key, header_hash, base_nonce)

        ms_ver = _time_fn(_ver, repeats=3)
        label_k = f"{csize // 1024}KiB"
        results.extend(
            [
                BenchmarkResult(
                    "strategies.cipher",
                    f"encrypt ({size_mib}MiB, {label_k})",
                    1,
                    ms_enc,
                    f"{size_mib / (ms_enc / 1000.0):,.1f} MiB/s",
                ),
                BenchmarkResult(
                    "strategies.cipher",
                    f"decrypt ({size_mib}MiB, {label_k})",
                    1,
                    ms_dec,
                    f"{size_mib / (ms_dec / 1000.0):,.1f} MiB/s",
                ),
                BenchmarkResult(
                    "strategies.cipher",
                    f"verify  ({size_mib}MiB, {label_k})",
                    1,
                    ms_ver,
                    f"{size_mib / (ms_ver / 1000.0):,.1f} MiB/s",
                ),
            ]
        )
    return results


def bench_manifest(quick: bool) -> BenchmarkResult:
    fast_kdf = Argon2idStrategy(Argon2Params(memory_cost=1024, time_cost=1, parallelism=1))
    n = 15 if quick else 50
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        with generate_dek() as dek:
            rec_raw, rec_str = generate_recovery_key()
            with rec_raw:
                manifest = create_manifest(dek, "pw", rec_raw, password_kdf=fast_kdf)

            def _run() -> None:
                for _ in range(n):
                    write_manifest_atomic(root, manifest)
                    loaded = read_manifest(root)
                    with unwrap_dek_with_recovery_key(loaded, rec_str) as udek:
                        verify_manifest_hmac(loaded, udek)
                        new_rec, _ = generate_recovery_key()
                        with new_rec:
                            with_rotated_recovery_key(loaded, udek, new_rec)

            ms = _time_fn(_run, repeats=3)
    return BenchmarkResult(
        "manifest",
        "atomic write+read+unwrap+hmac+rotate",
        n,
        ms,
        f"{n / (ms / 1000.0):,.1f} ops/s",
    )


def bench_file_format(quick: bool) -> list[BenchmarkResult]:
    size_mib = 4 if quick else 16
    payload = os.urandom(size_mib * 1024 * 1024)
    cipher = Aes256GcmChunkCipher()
    naming = ObfuscatedNamingStrategy()
    results: list[BenchmarkResult] = []

    with generate_dek() as dek:
        salt = os.urandom(16)
        n_sub = 200 if quick else 1_000

        def _subkey() -> None:
            for _ in range(n_sub):
                with derive_file_subkey(dek, salt):
                    pass

        ms_sub = _time_fn(_subkey, repeats=3)
        results.append(
            BenchmarkResult(
                "file_format",
                "derive_file_subkey",
                n_sub,
                ms_sub,
                f"{n_sub / (ms_sub / 1000.0):,.0f} ops/s",
            )
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "blob.bin"
            src.write_bytes(payload)

            t0 = time.perf_counter()
            enc_res = encrypt_file_in_place(src, root, dek, cipher, naming)
            ms_enc = (time.perf_counter() - t0) * 1000.0

            t0 = time.perf_counter()
            verify_encrypted_file(enc_res.target_path, root, dek, cipher)
            ms_ver = (time.perf_counter() - t0) * 1000.0

            t0 = time.perf_counter()
            decrypt_file_in_place(enc_res.target_path, root, dek, cipher, naming)
            ms_dec = (time.perf_counter() - t0) * 1000.0

            results.extend(
                [
                    BenchmarkResult(
                        "file_format",
                        f"encrypt_file_in_place ({size_mib}MiB)",
                        1,
                        ms_enc,
                        f"{size_mib / (ms_enc / 1000.0):,.1f} MiB/s",
                    ),
                    BenchmarkResult(
                        "file_format",
                        f"verify_encrypted_file ({size_mib}MiB)",
                        1,
                        ms_ver,
                        f"{size_mib / (ms_ver / 1000.0):,.1f} MiB/s",
                    ),
                    BenchmarkResult(
                        "file_format",
                        f"decrypt_file_in_place ({size_mib}MiB)",
                        1,
                        ms_dec,
                        f"{size_mib / (ms_dec / 1000.0):,.1f} MiB/s",
                    ),
                ]
            )
    return results


def bench_parallel_vs_sequential(quick: bool) -> list[BenchmarkResult]:
    """Compare SequentialExecutor vs ParallelThreadExecutor on a skewed-size multi-file vault."""
    fast_kdf = Argon2idStrategy(Argon2Params(memory_cost=1024, time_cost=1, parallelism=1))
    large_size = (512 * 1024) if quick else (2 * 1024 * 1024)
    small_size = 16 * 1024
    n_large = 4 if quick else 8
    n_small = 20 if quick else 48
    total_mib = (n_large * large_size + n_small * small_size) / (1024 * 1024)
    results: list[BenchmarkResult] = []

    executors: list[tuple[str, ExecutionStrategy]] = [
        ("SequentialExecutor", SequentialExecutor()),
        ("ParallelThreadExecutor", ParallelThreadExecutor()),
    ]
    for label, executor in executors:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Put small files first and large files last to stress LPT scheduling
            for i in range(n_small):
                (root / f"a_small_{i:03d}.bin").write_bytes(os.urandom(small_size))
            for i in range(n_large):
                (root / f"z_large_{i:03d}.bin").write_bytes(os.urandom(large_size))

            t0 = time.perf_counter()
            init = UninitializedDir(root).init_and_lock(
                "BenchPass!1", kdf_strategy=fast_kdf, executor=executor
            )
            ms_enc = (time.perf_counter() - t0) * 1000.0

            with init.vault.authenticate(PasswordCredential("BenchPass!1")) as auth:
                t0 = time.perf_counter()
                auth.verify_all(executor=executor)
                ms_ver = (time.perf_counter() - t0) * 1000.0

                t0 = time.perf_counter()
                auth.decrypt_in_place(executor=executor)
                ms_dec = (time.perf_counter() - t0) * 1000.0

            results.extend(
                [
                    BenchmarkResult(
                        "state+execution",
                        f"{label} encrypt ({total_mib:.1f}MiB)",
                        n_large + n_small,
                        ms_enc,
                        f"{total_mib / (ms_enc / 1000.0):,.1f} MiB/s",
                    ),
                    BenchmarkResult(
                        "state+execution",
                        f"{label} verify  ({total_mib:.1f}MiB)",
                        n_large + n_small,
                        ms_ver,
                        f"{total_mib / (ms_ver / 1000.0):,.1f} MiB/s",
                    ),
                    BenchmarkResult(
                        "state+execution",
                        f"{label} decrypt ({total_mib:.1f}MiB)",
                        n_large + n_small,
                        ms_dec,
                        f"{total_mib / (ms_dec / 1000.0):,.1f} MiB/s",
                    ),
                ]
            )
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run privvault micro- and macro-benchmarks.")
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Run smaller workloads for fast smoke benchmarking (~1-2s).",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit benchmark results as JSON.",
    )
    args = parser.parse_args(argv)

    all_results: list[BenchmarkResult] = [
        bench_secret(args.quick),
        bench_recovery(args.quick),
        *bench_path_safety(args.quick),
        bench_naming(args.quick),
        *bench_kdf(args.quick),
        *bench_cipher(args.quick),
        bench_manifest(args.quick),
        *bench_file_format(args.quick),
        *bench_parallel_vs_sequential(args.quick),
    ]

    if args.json_output:
        payload = {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "quick": args.quick,
            "results": [asdict(r) for r in all_results],
        }
        print(json.dumps(payload, indent=2))
        return 0

    print(
        f"privvault benchmarks | Python {sys.version.split()[0]} | "
        f"{platform.system()} ({os.cpu_count()} CPUs) | quick={args.quick}"
    )
    print("-" * 92)
    print(f"{'Module':<18} {'Benchmark':<38} {'Median (ms)':>12} {'Throughput':>20}")
    print("-" * 92)
    for r in all_results:
        print(f"{r.module:<18} {r.name:<38} {r.median_ms:>12.2f} {r.throughput_label:>20}")
    print("-" * 92)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
