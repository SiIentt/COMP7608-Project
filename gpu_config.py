"""Shared GPU execution & portability configuration for Trace.

Supports three seamless execution modes without touching source code:
  1. Local CUDA GPU (default when TRACE_EXEC_MODE=local, TRACE_SSH_HOST=local,
     or a local CUDA GPU is detected and TRACE_SSH_HOST is unset).
  2. Remote GPU over SSH (when TRACE_SSH_HOST is set, e.g. user@gpu.example.edu).
  3. Offline CPU degradation (when neither local CUDA nor TRACE_SSH_HOST is active).

Environment variables:
  TRACE_EXEC_MODE    "local" | "ssh" (optional; auto-detected when unset)
  TRACE_SSH_HOST     SSH target "<user>@<host>" or "local" (default: "")
  TRACE_SSH_PORT     SSH port (default: "22")
  TRACE_REMOTE_DIR   Remote project directory (default: "/root/comp7608-a4-v1")
  TRACE_REMOTE_PY    Remote Python interpreter (default: "python3")
  TRACE_BASE_MODEL   HuggingFace ID or local path for Qwen2.5-Coder-7B-Instruct
                     (default: auto -> legacy /root/models/... if present else
                      "Qwen/Qwen2.5-Coder-7B-Instruct")
  TRACE_ADAPTER      LoRA adapter path relative to project/adapters or remote dir
                     (default: "triage-lora-v5/epoch-1")
"""
import argparse
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LEGACY_LOCAL_MODEL = Path("/root/models/models/Qwen--Qwen2.5-Coder-7B-Instruct/snapshots/master")
DEFAULT_HF_MODEL = "Qwen/Qwen2.5-Coder-7B-Instruct"
DEFAULT_ADAPTER = "triage-lora-v5/epoch-1"
DEFAULT_V5_TAR = ROOT / "results/adapters-backup/triage-lora-v5-2026-11-29.tar.gz"
DEMO_SOLC_VERSIONS = ("0.5.17", "0.8.20", "0.4.9", "^0.4.10")


def remote_host():
    return os.environ.get("TRACE_SSH_HOST", "").strip()


def ssh_port():
    return os.environ.get("TRACE_SSH_PORT", "22").strip() or "22"


def remote_dir():
    return os.environ.get("TRACE_REMOTE_DIR", "/root/comp7608-a4-v1").strip() or "/root/comp7608-a4-v1"


def remote_py():
    return os.environ.get("TRACE_REMOTE_PY", "python3").strip() or "python3"


def resolve_model_arg():
    """Explicit override from TRACE_BASE_MODEL, or empty string to let runner auto-select."""
    return os.environ.get("TRACE_BASE_MODEL", "").strip()


def default_adapter():
    return os.environ.get("TRACE_ADAPTER", DEFAULT_ADAPTER).strip() or DEFAULT_ADAPTER


def ssh_base():
    return ["ssh", "-n", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-p", ssh_port(), remote_host()]


def scp_base():
    return ["scp", "-o", "BatchMode=yes", "-P", ssh_port()]


@lru_cache(maxsize=1)
def local_cuda_available():
    """Check whether this machine has a working NVIDIA CUDA GPU without importing torch."""
    smi = shutil.which("nvidia-smi")
    if smi:
        try:
            proc = subprocess.run([smi, "-L"], capture_output=True, text=True, timeout=5)
            if proc.returncode == 0 and "GPU " in (proc.stdout or ""):
                return True
        except Exception:
            pass
    try:
        import torch
        return bool(torch.cuda.is_available())
    except Exception:
        return False


def exec_mode():
    """Return 'local' or 'ssh' based on env vars and local CUDA availability."""
    forced = os.environ.get("TRACE_EXEC_MODE", "").strip().lower()
    if forced in ("local", "ssh"):
        return forced
    host = remote_host()
    if host.lower() == "local":
        return "local"
    if host:
        return "ssh"
    if local_cuda_available():
        return "local"
    return "ssh"


def gpu_reachable(timeout=4.0):
    """Fast reachability check: local CUDA device in local mode, else 4s TCP probe on SSH target."""
    if exec_mode() == "local":
        return local_cuda_available()
    host_spec = remote_host()
    if not host_spec:
        return False
    host = host_spec.split("@")[-1]
    try:
        with socket.create_connection((host, int(ssh_port())), timeout=timeout):
            return True
    except OSError:
        return False


def unavailable_reason():
    if exec_mode() == "local":
        return "Local CUDA GPU is unavailable; set TRACE_SSH_HOST for remote execution or use --no-model."
    if not remote_host():
        return "No GPU configured (local CUDA not found and TRACE_SSH_HOST is unset)."
    return f"GPU instance unreachable at {remote_host()}:{ssh_port()}; model judgement unavailable."


def resolve_local_adapter(adapter_spec=None):
    """Locate a local LoRA adapter directory, unpacking the shipped v5 backup tarball on demand."""
    spec = (adapter_spec or default_adapter()).strip()
    candidates = [
        Path(spec),
        ROOT / spec,
        ROOT / "adapters" / spec,
    ]
    for cand in candidates:
        if (cand / "adapter_config.json").exists():
            return cand.resolve()

    if spec.replace("\\", "/").startswith("triage-lora-v5") and DEFAULT_V5_TAR.exists():
        target_root = ROOT / "adapters"
        target_root.mkdir(parents=True, exist_ok=True)
        with tarfile.open(DEFAULT_V5_TAR, "r:gz") as tf:
            tf.extractall(target_root)
        unpacked = target_root / spec
        if (unpacked / "adapter_config.json").exists():
            return unpacked.resolve()

    raise FileNotFoundError(
        f"Local adapter '{spec}' not found. Unpack '{DEFAULT_V5_TAR.name}' into '{ROOT / 'adapters'}' "
        f"or pass --adapter <path>."
    )


def status_summary():
    mode = exec_mode()
    return {
        "mode": mode,
        "reachable": gpu_reachable(),
        "local_cuda": local_cuda_available(),
        "ssh_host": remote_host(),
        "ssh_port": ssh_port(),
        "remote_dir": remote_dir(),
        "base_model": resolve_model_arg() or (str(LEGACY_LOCAL_MODEL) if LEGACY_LOCAL_MODEL.exists() else DEFAULT_HF_MODEL),
        "adapter": default_adapter(),
    }


def check_environment():
    """Fast environment readiness check (<2s, zero GPU allocation) for local/SSH deployment."""
    import triage_scan

    smi = shutil.which("nvidia-smi")
    gpus = []
    if smi:
        try:
            proc = subprocess.run(
                [smi, "--query-gpu=name,memory.total", "--format=csv,noheader"],
                capture_output=True, text=True, timeout=5,
            )
            if proc.returncode == 0 and proc.stdout:
                gpus = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        except Exception:
            pass

    gpu_info = status_summary()
    gpu_info["nvidia_smi"] = gpus

    pkg_names = ("torch", "transformers", "peft", "bitsandbytes", "accelerate", "web3", "eth_tester")
    packages = {name: bool(importlib.util.find_spec(name)) for name in pkg_names}

    slither_exe = triage_scan.SLITHER
    slither_ok = slither_exe.exists() or bool(shutil.which(str(slither_exe)))

    compilers = triage_scan.COMPILERS
    demo_req = list(DEMO_SOLC_VERSIONS)
    installed = [v for v, p in compilers.items() if p.is_file()]
    demo_present = []
    demo_missing = []
    for req in demo_req:
        specs = triage_scan.pragma_specs(req)
        if any(triage_scan._satisfies(v, specs) for v in installed):
            demo_present.append(req)
        else:
            demo_missing.append(req)

    spec = default_adapter()
    unpacked = (
        (Path(spec) / "adapter_config.json").exists()
        or (ROOT / spec / "adapter_config.json").exists()
        or (ROOT / "adapters" / spec / "adapter_config.json").exists()
    )

    return {
        "python": sys.version.split()[0],
        "executable": sys.executable,
        "gpu": gpu_info,
        "packages": packages,
        "slither": {"ok": slither_ok, "path": str(slither_exe)},
        "solc": {
            "total": len(compilers),
            "demo_required": demo_req,
            "demo_present": demo_present,
            "demo_missing": demo_missing,
        },
        "adapter": {
            "spec": spec,
            "unpacked": unpacked,
            "archive_ready": DEFAULT_V5_TAR.exists(),
            "archive_path": str(DEFAULT_V5_TAR),
        },
        "hf_endpoint": os.environ.get("HF_ENDPOINT", "").strip(),
    }


def print_check(info):
    """Print a concise human-readable readiness checklist with 1-line fix commands."""
    gpu = info["gpu"]
    print(f"[OK]   Python {info['python']} ({info['executable']})")
    if gpu["reachable"]:
        gpus = "; ".join(gpu.get("nvidia_smi") or []) or gpu["mode"]
        print(f"[OK]   GPU mode={gpu['mode']} reachable=True ({gpus})")
    else:
        print(f"[WARN] GPU mode={gpu['mode']} reachable=False -> {unavailable_reason()}")

    missing_pkgs = [k for k, ok in info["packages"].items() if not ok]
    if not missing_pkgs:
        print(f"[OK]   Python packages ready ({len(info['packages'])}/{len(info['packages'])})")
    else:
        print(f"[WARN] Missing packages: {', '.join(missing_pkgs)}")
        print("       Fix: pip install -r requirements.txt")

    sl = info["slither"]
    if sl["ok"]:
        print(f"[OK]   Slither found: {sl['path']}")
    else:
        print(f"[WARN] Slither not found ({sl['path']})")
        print("       Fix: pip install slither-analyzer==0.11.6")

    sc = info["solc"]
    if not sc["demo_missing"] and sc["total"] > 0:
        print(f"[OK]   solc compilers ready: {sc['total']} installed (all 4 demo pragmas satisfied)")
    else:
        print(f"[WARN] solc compilers total={sc['total']}, missing demo pragmas: {', '.join(sc['demo_missing'])}")
        fix_vers = [("0.4.26" if v.startswith("^0.4.") else v.lstrip("^")) for v in (sc["demo_missing"] or sc["demo_required"])]
        print("       Fix: solc-select install " + " ".join(fix_vers))

    ad = info["adapter"]
    if ad["unpacked"]:
        print(f"[OK]   LoRA adapter unpacked: {ad['spec']}")
    elif ad["archive_ready"]:
        print(f"[OK]   LoRA tarball ready (auto-unpacks on first run): {Path(ad['archive_path']).name}")
    else:
        print(f"[WARN] LoRA adapter missing ({ad['spec']})")

    hf_ep = info["hf_endpoint"] or "default (https://huggingface.co)"
    print(f"[INFO] Base model: {gpu['base_model']} | HF_ENDPOINT={hf_ep}")
    if not info["hf_endpoint"] and not Path(gpu["base_model"]).exists():
        print("       Tip: if HuggingFace is slow/blocked, set HF_ENDPOINT=https://hf-mirror.com or TRACE_BASE_MODEL=<local_dir>")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Trace GPU & runtime environment check")
    parser.add_argument("--check", action="store_true", help="run readiness check (default)")
    parser.add_argument("--json", action="store_true", help="output JSON instead of text")
    args = parser.parse_args()
    summary = check_environment()
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print_check(summary)
