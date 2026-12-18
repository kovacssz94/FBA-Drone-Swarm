from __future__ import annotations

import argparse
import csv
import gc
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
import tracemalloc
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Sequence

import cryptography

from .crypto import ed25519_public_bytes, verify_ed25519
from .messages import ConsensusEnvelope, Phase
from .navigation import NavigationRecord
from .scenarios import build_demo_swarm, run_quarantine_scenario, run_replacement_scenario
from .session import establish_authorized_pairwise_session


try:
    import psutil  # type: ignore
except ImportError:  # pragma: no cover - intentionally optional
    psutil = None


@dataclass(frozen=True)
class Distribution:
    samples: int
    mean_us: float
    median_us: float
    stdev_us: float
    minimum_us: float
    p95_us: float
    p99_us: float
    maximum_us: float
    mean_cpu_us: float
    cpu_to_wall_percent: float
    cpu_measurement_repetitions: int
    cpu_measurement_total_us: float
    tracemalloc_peak_bytes: int
    rss_before_bytes: int | None
    rss_after_bytes: int | None


def percentile(values: Sequence[float], quantile: float) -> float:
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * quantile
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def rss_bytes() -> int | None:
    if psutil is None:
        return None
    return int(psutil.Process().memory_info().rss)


def benchmark_operation(
    name: str,
    operation: Callable[[], object],
    warmup: int,
    iterations: int,
    raw_rows: list[dict],
    slot_count: int,
) -> Distribution:
    for _ in range(warmup):
        operation()
    wall_values: list[float] = []
    gc.collect()
    rss_before = rss_bytes()
    for iteration in range(iterations):
        wall_start = time.perf_counter_ns()
        operation()
        wall_ns = time.perf_counter_ns() - wall_start
        wall_us = wall_ns / 1000
        wall_values.append(wall_us)
        raw_rows.append({
            "slot_count": slot_count,
            "operation": name,
            "iteration": iteration,
            "wall_us": f"{wall_us:.3f}",
        })
    rss_after = rss_bytes()
    gc.collect()
    tracemalloc.start()
    operation()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    mean_wall = statistics.mean(wall_values)

    # Windows process CPU clocks are commonly too coarse for one sub-millisecond
    # operation.  Measure a separate repeated batch and amortize its total CPU
    # time instead of publishing quantized per-call values (often 0 or 15.625 ms).
    cpu_repetitions = max(iterations, 10)
    cpu_total_ns = 0
    while True:
        cpu_start = time.process_time_ns()
        for _ in range(cpu_repetitions):
            operation()
        cpu_total_ns = time.process_time_ns() - cpu_start
        if cpu_total_ns >= 100_000_000 or cpu_repetitions >= 1_000_000:
            break
        cpu_repetitions *= 2
    mean_cpu = cpu_total_ns / cpu_repetitions / 1000
    return Distribution(
        samples=iterations,
        mean_us=mean_wall,
        median_us=statistics.median(wall_values),
        stdev_us=statistics.stdev(wall_values) if len(wall_values) > 1 else 0.0,
        minimum_us=min(wall_values),
        p95_us=percentile(wall_values, 0.95),
        p99_us=percentile(wall_values, 0.99),
        maximum_us=max(wall_values),
        mean_cpu_us=mean_cpu,
        cpu_to_wall_percent=(100 * mean_cpu / mean_wall) if mean_wall else 0.0,
        cpu_measurement_repetitions=cpu_repetitions,
        cpu_measurement_total_us=cpu_total_ns / 1000,
        tracemalloc_peak_bytes=peak,
        rss_before_bytes=rss_before,
        rss_after_bytes=rss_after,
    )


def read_first(paths: Sequence[str]) -> str | None:
    for raw_path in paths:
        path = Path(raw_path)
        try:
            return path.read_text().strip()
        except OSError:
            pass
    return None


def cpu_model() -> str:
    """Return a useful CPU label on Windows, Linux, and other platforms."""
    if sys.platform == "win32":
        try:
            import winreg

            key_path = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                return str(winreg.QueryValueEx(key, "ProcessorNameString")[0]).strip()
        except (ImportError, OSError):
            pass
    if sys.platform.startswith("linux"):
        try:
            fields = {}
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if ":" in line:
                    name, value = line.split(":", 1)
                    fields.setdefault(name.strip(), value.strip())
            for name in ("model name", "Model", "Hardware"):
                if fields.get(name):
                    return fields[name]
        except OSError:
            pass
    return platform.processor() or platform.machine() or "unknown"


def platform_metadata() -> dict:
    temperature_raw = read_first([
        "/sys/class/thermal/thermal_zone0/temp",
        "/sys/class/hwmon/hwmon0/temp1_input",
    ])
    temperature_c = None
    if temperature_raw:
        try:
            value = float(temperature_raw)
            temperature_c = value / 1000 if value > 200 else value
        except ValueError:
            pass
    throttling = None
    vcgencmd = shutil.which("vcgencmd")
    if vcgencmd:
        try:
            throttling = subprocess.check_output([vcgencmd, "get_throttled"], text=True, timeout=2).strip()
        except (OSError, subprocess.SubprocessError):
            throttling = "unavailable"
    return {
        "run_id": str(uuid.uuid4()),
        "utc_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python": sys.version,
        "cryptography": cryptography.__version__,
        "psutil_available": psutil is not None,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_model": cpu_model(),
        "logical_cpu_count": os.cpu_count(),
        "cpu_governor": read_first([
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
            "/sys/devices/system/cpu/cpufreq/policy0/scaling_governor",
        ]),
        "temperature_c_at_start": temperature_c,
        "raspberry_pi_throttled_at_start": throttling,
        "notes": [
            "Wall time is local single-process processing time; it is not radio/network latency.",
            "tracemalloc reports Python-managed allocations and excludes native allocator memory.",
            "RSS is included only when psutil is installed and is a process-level observation, not per-operation allocation.",
            "Mean CPU time is amortized over a separate repeated batch to avoid sub-millisecond clock quantization.",
            "PUF evaluation and fuzzy-extractor reconstruction are outside this software benchmark.",
        ],
    }


def benchmark_size(slot_count: int, warmup: int, iterations: int, scenario_iterations: int, raw_rows: list[dict]) -> dict:
    swarm = build_demo_swarm(slot_count)
    manifest = swarm.manifest
    holders = list(swarm.configuration.holder_map.values())
    signer = swarm.identity_keys[holders[0]]
    message = b"benchmark-message" * 8
    signature = signer.sign(message)
    handshake_for_frame = establish_authorized_pairwise_session(
        manifest=manifest,
        configuration=swarm.configuration,
        initiator_id=holders[0],
        initiator_key=swarm.identity_keys[holders[0]],
        responder_id=holders[1],
        responder_key=swarm.identity_keys[holders[1]],
    )
    navigation = NavigationRecord(
        manifest.swarm_id, manifest.epoch, manifest.manifest_id, 0, holders[0], 1,
        100_000_000, (1000, 2000, 3000), (500, 0, 0), 100,
    ).wire_bytes

    quarantine_baseline = run_quarantine_scenario(swarm)
    quarantine_certificate = next(iter(quarantine_baseline.certificates.values()))
    example_statement = quarantine_baseline.statement
    example_envelope = ConsensusEnvelope.create(
        phase=Phase.VOTE,
        swarm_id=manifest.swarm_id,
        epoch=manifest.epoch,
        manifest_id=manifest.manifest_id,
        configuration_version=0,
        instance_id=example_statement.instance_id,
        slot_id="slot-000",
        holder_id=holders[0],
        statement_hash=example_statement.statement_hash,
        counter=1,
        private_key=signer,
    )

    def handshake_operation() -> object:
        return establish_authorized_pairwise_session(
            manifest=manifest,
            configuration=swarm.configuration,
            initiator_id=holders[0],
            initiator_key=swarm.identity_keys[holders[0]],
            responder_id=holders[1],
            responder_key=swarm.identity_keys[holders[1]],
        )

    def protected_frame_roundtrip() -> object:
        wire = handshake_for_frame.initiator.outgoing.seal("NAV-STATE", navigation, 0)
        return handshake_for_frame.responder.incoming.open(wire, "NAV-STATE", 0)

    operations: list[tuple[str, Callable[[], object], int]] = [
        ("ed25519_sign", lambda: signer.sign(message), iterations),
        ("ed25519_verify", lambda: verify_ed25519(ed25519_public_bytes(signer.public_key()), signature, message), iterations),
        ("manifest_verify", lambda: swarm.signed_manifest.verify(swarm.gs_public_key, now=2_000_000_000), iterations),
        ("x25519_authenticated_handshake", handshake_operation, iterations),
        ("pairwise_aesgcm_navigation_roundtrip", protected_frame_roundtrip, iterations),
        ("vote_envelope_sign", lambda: ConsensusEnvelope.create(
            phase=Phase.VOTE,
            swarm_id=manifest.swarm_id,
            epoch=manifest.epoch,
            manifest_id=manifest.manifest_id,
            configuration_version=0,
            instance_id=example_statement.instance_id,
            slot_id="slot-000",
            holder_id=holders[0],
            statement_hash=example_statement.statement_hash,
            counter=1,
            private_key=signer,
        ), iterations),
        ("vote_envelope_verify", lambda: example_envelope.verify(manifest, swarm.configuration), iterations),
        ("quorum_certificate_verify", lambda: quarantine_certificate.verify(manifest, swarm.configuration), iterations),
        ("full_quarantine_local_processing", lambda: run_quarantine_scenario(swarm), scenario_iterations),
        ("full_replacement_local_processing", lambda: run_replacement_scenario(swarm), scenario_iterations),
    ]
    distributions = {
        name: asdict(benchmark_operation(name, operation, warmup, count, raw_rows, slot_count))
        for name, operation, count in operations
    }
    replacement_run, replacement_certificate, _ = run_replacement_scenario(swarm)
    sample_handshake = handshake_operation()
    sample_frame = handshake_for_frame.initiator.outgoing.seal("NAV-STATE", navigation, 0)
    communication = {
        "signed_manifest_bytes": len(swarm.signed_manifest.wire_bytes()),
        "navigation_plaintext_bytes": len(navigation),
        "protected_navigation_frame_bytes": len(sample_frame),
        "four_message_handshake_bytes": sample_handshake.communication_bytes,
        "vote_envelope_bytes": len(example_envelope.wire_bytes),
        "accept_envelope_bytes": len(quarantine_baseline.accept_envelopes[0].wire_bytes),
        "quarantine_certificate_bytes": len(quarantine_certificate.wire_bytes),
        "quarantine_broadcast_transmissions": quarantine_baseline.network_message_count,
        "quarantine_broadcast_bytes": quarantine_baseline.network_bytes,
        "replacement_certificate_bytes": len(replacement_certificate.wire_bytes),
        "replacement_broadcast_transmissions": replacement_run.network_message_count,
        "replacement_broadcast_bytes": replacement_run.network_bytes,
        "measurement_note": "All sizes are len() of the exact canonical byte strings emitted by this implementation.",
    }
    return {"slot_count": slot_count, "operations": distributions, "communication": communication}


def main() -> None:
    parser = argparse.ArgumentParser(description="Reproducible Raspberry Pi-compatible FBA-UAV benchmark")
    parser.add_argument("--sizes", type=int, nargs="+", default=[5, 10, 20, 40])
    parser.add_argument("--warmup", type=int, default=10)
    parser.add_argument("--iterations", type=int, default=100)
    parser.add_argument("--scenario-iterations", type=int, default=20)
    parser.add_argument("--output", type=Path, default=Path("results/latest"))
    parser.add_argument("--quick", action="store_true", help="Use two warmups and three measured runs")
    args = parser.parse_args()
    if args.quick:
        args.warmup, args.iterations, args.scenario_iterations = 2, 3, 3
    if any(size < 4 for size in args.sizes):
        parser.error("Every swarm size must be at least four")
    args.output.mkdir(parents=True, exist_ok=True)
    metadata = platform_metadata()
    raw_rows: list[dict] = []
    results = [
        benchmark_size(size, args.warmup, args.iterations, args.scenario_iterations, raw_rows)
        for size in args.sizes
    ]
    metadata["temperature_c_at_end"] = platform_metadata()["temperature_c_at_start"]
    summary = {
        "metadata": metadata,
        "parameters": {
            "sizes": args.sizes,
            "warmup": args.warmup,
            "iterations": args.iterations,
            "scenario_iterations": args.scenario_iterations,
        },
        "results": results,
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    with (args.output / "raw_timings.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=["slot_count", "operation", "iteration", "wall_us"])
        writer.writeheader()
        writer.writerows(raw_rows)
    print(json.dumps({
        "summary": str(args.output / "summary.json"),
        "raw_timings": str(args.output / "raw_timings.csv"),
        "sizes": args.sizes,
    }, indent=2))


if __name__ == "__main__":
    main()
