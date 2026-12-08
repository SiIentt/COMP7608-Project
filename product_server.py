"""Product web server: upload one .sol or a .zip project -> Slither + model -> merged report.

    python -B product_server.py --port 7630

Endpoints
    GET  /                    product.html
    POST /api/review          {"filename": str, "source": str} -> {"job": id}
    GET  /api/job/<id>        {"status": "running|done|error", "report": {...}} 
    GET  /api/report/<id>.json  download the merged report

A zip travels as {"filename": "proj.zip", "zip_base64": "<std base64 of the archive>"}:
JSON cannot carry raw bytes, and the filename suffix selects the project path. One .sol
keeps travelling as {"filename": ..., "source": <text>}.
"""
import argparse
import base64
import binascii
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import gpu_config
import project_intake

ROOT = Path(__file__).resolve().parent
INTAKE_ROOT = ROOT / ".tmp" / "intake"


def work_dir():
    """Temp dir on the workspace's drive: solc remaps are relative paths, and an
    intake on another drive would force absolute ones that crytic-compile mangles."""
    try:
        INTAKE_ROOT.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix="product-", dir=str(INTAKE_ROOT)))
    except OSError:
        return Path(tempfile.mkdtemp(prefix="product-"))
HERE = ROOT / "results/product-v1"
PAGE = HERE / "product.html"
EVAL_PAGE = HERE / "eval-report.html"
EXAMPLES = [
    {
        "id": "reentrancy",
        "name": "reentrancy_insecure.sol",
        "path": ROOT / "demo/examples/reentrancy_insecure.sol",
        "tag_en": "0.5.17 · Reentrancy",
        "tag_zh": "0.5.17 · 重入漏洞",
    },
    {
        "id": "completion",
        "name": "CompletionRate.sol",
        "path": ROOT / "demo/examples/CompletionRate.sol",
        "tag_en": "0.8.20 · Divide-before-multiply",
        "tag_zh": "0.8.20 · 先除后乘",
    },
    {
        "id": "blackjack",
        "name": "blackjack.sol",
        "path": ROOT / "demo/examples/blackjack.sol",
        "tag_en": "0.4.9 · Multi-alert (6)",
        "tag_zh": "0.4.9 · 多告警示例 (6条)",
    },
    {
        "id": "arithmetic",
        "name": "insecure_transfer.sol",
        "path": ROOT / "demo/examples/insecure_transfer.sol",
        "tag_en": "0.4.10 · Arithmetic overflow",
        "tag_zh": "0.4.10 · 算术溢出",
    },
]
JOBS = {}
LOCK = threading.Lock()
MAX_BYTES = 64 * 1024
MAX_LINES = 1200
MAX_ZIP_BYTES = project_intake.MAX_ZIP_BYTES
NO_MODEL = False
DISCOVER_COT_MODE = os.environ.get("TRACE_DISCOVER_MODE", "single_stage")


def validate(name, source):
    if not name.endswith(".sol"):
        return "Only .sol files are accepted."
    raw = source.encode("utf-8")
    if len(raw) > MAX_BYTES:
        return "File is larger than 64 KB."
    lines = source.splitlines()
    if len(lines) > MAX_LINES:
        return "File has %d lines; the demo limit is %d." % (len(lines), MAX_LINES)
    if not re.search(r"pragma\s+solidity", source):
        return "No pragma solidity line found; cannot pick a compiler."
    if re.search(r"^\s*import\s", source, re.M):
        return "This contract imports other files; upload the whole project as .zip instead."
    return None


def command_for(target, out_dir, project=False, name=None):
    command = [sys.executable, str(ROOT / "run_pipeline.py"), str(target), "--out", str(out_dir)]
    if project:
        command.extend(["--project", "--name", str(name)])
    if NO_MODEL:
        command.append("--no-model")
    return command


def child_env():
    """Force UTF-8 out of the pipeline so a non-ASCII workspace path survives the pipe."""
    return dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")


def report_from(proc, out_dir):
    """Report path the pipeline announced on stdout, else the single-file name convention."""
    for line in reversed((proc.stdout or "").strip().splitlines()):
        try:
            payload = json.loads(line)
        except ValueError:
            continue
        if isinstance(payload, dict) and payload.get("report"):
            announced = Path(payload["report"])
            if announced.exists():
                return announced
    found = sorted(Path(out_dir).glob("report-*.json"))
    return found[0] if found else None


def finish(job_id, proc, out_dir, started):
    """Publish the report, or the readable pipeline error when no report was written."""
    tail = ((proc.stderr or "").strip() + "\n" + (proc.stdout or "").strip()).strip().splitlines()[-8:]
    note = ("pipeline exit %s: " % proc.returncode) + " ".join(tail)[-1200:]
    report_path = report_from(proc, out_dir)
    if report_path is None or not report_path.exists():
        with LOCK:
            JOBS[job_id].update(status="error", error=note or "the pipeline wrote no report",
                                seconds=round(time.time() - started, 1))
        return
    report = json.loads(report_path.read_text(encoding="utf-8"))
    with LOCK:
        JOBS[job_id].update(status="done", report=report,
                            warning=note if proc.returncode else "",
                            seconds=round(time.time() - started, 1))


def run_job(job_id, filename, source):
    work = work_dir()
    target = work / Path(filename).name
    target.write_text(source, encoding="utf-8")
    out_dir = work / "out"
    out_dir.mkdir()
    with LOCK:
        JOBS[job_id].update(work_dir=str(work), source_root=str(work), patches={}, cot_discover={})
    started = time.time()
    try:
        proc = subprocess.run(command_for(target, out_dir), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=900, cwd=str(ROOT),
                              env=child_env())
        finish(job_id, proc, out_dir, started)
    except subprocess.TimeoutExpired:
        with LOCK:
            JOBS[job_id].update(status="error", error="Review timed out after 900 s (GPU unreachable?).")
    except Exception as exc:  # noqa: BLE001 - surface any failure to the UI
        with LOCK:
            JOBS[job_id].update(status="error", error=str(exc)[:400])


def run_project_job(job_id, filename, data):
    """Unpack the archive into a temp dir, then run the same pipeline in project mode."""
    work = work_dir()
    started = time.time()
    try:
        intake = project_intake.extract_zip(data, work / "project")
        root = Path(intake["root"])
        name = Path(filename).stem or "project"
        with LOCK:
            JOBS[job_id].update(files=len(intake["sol_files"]), skipped=intake["skipped"][:5],
                                root_name=root.name, work_dir=str(work), source_root=str(root), patches={}, cot_discover={})
        out_dir = work / "out"
        out_dir.mkdir()
        proc = subprocess.run(command_for(root, out_dir, project=True, name=name),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=1800, cwd=str(ROOT), env=child_env())
        finish(job_id, proc, out_dir, started)
    except ValueError as exc:  # archive rejected by the intake budget
        with LOCK:
            JOBS[job_id].update(status="error", error=str(exc)[:400],
                                seconds=round(time.time() - started, 1))
    except subprocess.TimeoutExpired:
        with LOCK:
            JOBS[job_id].update(status="error", error="Review timed out after 1800 s.")
    except Exception as exc:  # noqa: BLE001 - surface any failure to the UI
        with LOCK:
            JOBS[job_id].update(status="error", error=str(exc)[:400])


class Handler(BaseHTTPRequestHandler):
    server_version = "TraceProduct/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.log_date_time_string(), fmt % args))

    def send_json(self, payload, code=200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            if not PAGE.exists():
                self.send_json({"error": "product.html missing"}, 500)
                return
            body = PAGE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if path in ("/eval", "/eval.html"):
            if not EVAL_PAGE.exists():
                self.send_json({"error": "eval-report.html missing"}, 404)
                return
            body = EVAL_PAGE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/eval":
            panel_path = HERE / "eval-panel.json"
            if not panel_path.exists():
                self.send_json({"error": "eval-panel.json missing"}, 404)
                return
            self.send_json(json.loads(panel_path.read_text(encoding="utf-8")))
            return
        if path == "/api/examples":
            items = []
            for ex in EXAMPLES:
                if ex["path"].exists():
                    items.append({
                        "id": ex["id"],
                        "name": ex["name"],
                        "bytes": ex["path"].stat().st_size,
                        "tag_en": ex["tag_en"],
                        "tag_zh": ex["tag_zh"],
                    })
            self.send_json({"examples": items})
            return
        if path.startswith("/api/example/"):
            ex_id = path.rsplit("/", 1)[-1]
            ex = next((item for item in EXAMPLES if item["id"] == ex_id), None)
            if ex is None or not ex["path"].exists():
                self.send_json({"error": "unknown example"}, 404)
                return
            source = ex["path"].read_text(encoding="utf-8")
            self.send_json({"id": ex["id"], "filename": ex["name"], "source": source})
            return
        if path.startswith("/api/job/"):
            job_id = path.rsplit("/", 1)[-1]
            with LOCK:
                job = JOBS.get(job_id)
                if job is None:
                    self.send_json({"error": "unknown job"}, 404)
                    return
                self.send_json({"status": job["status"], "error": job.get("error"),
                                "warning": job.get("warning"), "kind": job.get("kind", "file"),
                                "files": job.get("files"), "seconds": job.get("seconds"),
                                "report": job.get("report")})
            return
        if path.startswith("/api/report/"):
            want_html = path.endswith(".html")
            job_id = path.rsplit("/", 1)[-1].replace(".json", "").replace(".html", "")
            with LOCK:
                job = JOBS.get(job_id) or {}
                report = job.get("report")
            if not report:
                self.send_json({"error": "no report for this job"}, 404)
                return
            if want_html:
                import report_html
                try:
                    body = report_html.render(report).encode("utf-8")
                except Exception as exc:  # noqa: BLE001 - the text report is single-file shaped
                    self.send_json({"error": "html export unavailable for this report: %s" % exc}, 500)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Disposition",
                             'attachment; filename="%s"' % report["contract"]["file"].replace(".sol", ".json"))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        route = self.path.split("?")[0]
        if route not in ("/api/review", "/api/patch", "/api/discover"):
            self.send_json({"error": "not found"}, 404)
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            self.send_json({"error": "bad request: %s" % exc}, 400)
            return
        if route == "/api/patch":
            self.handle_patch(payload)
            return
        if route == "/api/discover":
            self.handle_discover(payload)
            return
        try:
            name = str(payload.get("filename") or "")
            source = str(payload.get("source") or "")
            archive = str(payload.get("zip_base64") or "")
        except Exception as exc:  # noqa: BLE001
            self.send_json({"error": "bad request: %s" % exc}, 400)
            return
        if name.lower().endswith(".zip"):
            self.start_project(name, archive)
            return
        problem = validate(name, source)
        if problem:
            self.send_json({"error": problem}, 400)
            return
        job_id = uuid.uuid4().hex[:12]
        with LOCK:
            JOBS[job_id] = {"status": "running", "filename": name, "started": time.time()}
        threading.Thread(target=run_job, args=(job_id, name, source), daemon=True).start()
        self.send_json({"job": job_id, "filename": name})

    def start_project(self, name, archive):
        """Validate the archive envelope here so a bad upload fails fast, then scan in a thread."""
        limit = MAX_ZIP_BYTES
        if not archive:
            self.send_json({"error": "a .zip upload needs zip_base64"}, 400)
            return
        if len(archive) > (limit // 3 + 1) * 4 + 8:
            self.send_json({"error": "Archive is larger than %d MB." % (limit // (1024 * 1024))}, 400)
            return
        try:
            data = base64.b64decode(archive, validate=True)
        except (binascii.Error, ValueError):
            self.send_json({"error": "zip_base64 is not valid base64."}, 400)
            return
        if len(data) > limit:
            self.send_json({"error": "Archive is %d KB; the limit is %d KB."
                                     % (len(data) // 1024, limit // 1024)}, 400)
            return
        job_id = uuid.uuid4().hex[:12]
        with LOCK:
            JOBS[job_id] = {"status": "running", "filename": name, "kind": "project",
                            "started": time.time()}
        threading.Thread(target=run_project_job, args=(job_id, name, data), daemon=True).start()
        self.send_json({"job": job_id, "filename": name, "kind": "project"})

    def handle_patch(self, payload):
        job_id = str(payload.get("job") or "")
        cid = str(payload.get("cid") or "")
        if not job_id or not cid:
            self.send_json({"error": "job and cid are required"}, 400)
            return
        with LOCK:
            job = JOBS.get(job_id)
            if job is None or job.get("status") != "done" or not job.get("report"):
                self.send_json({"error": "report not ready for this job"}, 404)
                return
            cached = (job.get("patches") or {}).get(cid)
            if cached is not None:
                self.send_json(cached)
                return
            finding = next((f for f in job["report"].get("findings", []) if f.get("cid") == cid), None)
            if finding is None:
                self.send_json({"error": "finding not found"}, 404)
                return
            source_root = Path(job.get("source_root") or job.get("work_dir") or "")
            rel_file = finding.get("source_file") or Path(job.get("filename") or "").name

        target_path = source_root / rel_file
        if not target_path.exists():
            self.send_json({"error": "original source file is unavailable"}, 404)
            return
        import repair_patch
        if NO_MODEL:
            self.send_json({"error": "Patch generation is disabled in --no-model mode."}, 503)
            return
        if not repair_patch.gpu_reachable():
            self.send_json({"error": f"Patch generation unavailable: {gpu_config.unavailable_reason()}"}, 503)
            return

        source_text = target_path.read_text(encoding="utf-8", errors="replace")
        try:
            res = repair_patch.generate_live_patch(source_text, target_path.name, finding)
        except Exception as exc:  # noqa: BLE001
            self.send_json({"error": str(exc)[:400]}, 502)
            return

        with LOCK:
            if job_id in JOBS:
                JOBS[job_id].setdefault("patches", {})[cid] = res
        self.send_json(res)

    def handle_discover(self, payload):
        job_id = str(payload.get("job") or "")
        if not job_id:
            self.send_json({"error": "job is required"}, 400)
            return
        req_mode = str(payload.get("mode") or DISCOVER_COT_MODE)
        mode = req_mode if req_mode in ("two_stage", "single_stage") else DISCOVER_COT_MODE
        force = bool(payload.get("force"))
        with LOCK:
            job = JOBS.get(job_id)
            if job is None or job.get("status") != "done" or not job.get("report"):
                self.send_json({"error": "report not ready for this job"}, 404)
                return
            cached = None if force else (job.get("cot_discover") or {}).get(mode)
            if cached is not None:
                self.send_json(cached)
                return
            report = job["report"]
            source_root = Path(job.get("source_root") or job.get("work_dir") or "")
            rel_files = [rec["path"] for rec in (report.get("contract", {}).get("files") or []) if rec.get("path")]
            if not rel_files and job.get("filename"):
                rel_files = [Path(job["filename"]).name]
            slither_findings = report.get("findings") or []

        if not source_root.exists():
            self.send_json({"error": "original source files are unavailable"}, 404)
            return
        import discover_cot
        if NO_MODEL:
            self.send_json({"error": "7B CoT discovery is disabled in --no-model mode."}, 503)
            return
        if not discover_cot.gpu_reachable():
            self.send_json({"error": f"7B CoT scan unavailable: {gpu_config.unavailable_reason()}"}, 503)
            return

        try:
            res = discover_cot.run_live_discover(source_root, rel_files, slither_findings, mode=mode)
        except Exception as exc:  # noqa: BLE001
            self.send_json({"error": str(exc)[:400]}, 502)
            return

        with LOCK:
            if job_id in JOBS:
                JOBS[job_id].setdefault("cot_discover", {})[mode] = res
        self.send_json(res)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1; use 0.0.0.0 for LAN/container)")
    parser.add_argument("--port", type=int, default=7630)
    parser.add_argument("--open", action="store_true")
    parser.add_argument("--no-model", action="store_true", help="skip the 7B GPU pass (run Slither + deterministic evidence cards only)")
    args = parser.parse_args()
    global NO_MODEL
    NO_MODEL = args.no_model
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    display_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    url = "http://%s:%d/" % (display_host, args.port)
    print(json.dumps({
        "listening": url,
        "bind": "%s:%d" % (args.host, args.port),
        "page": str(PAGE),
        "mode": "no-model" if args.no_model else gpu_config.exec_mode(),
        "gpu_reachable": False if args.no_model else gpu_config.gpu_reachable(),
    }, ensure_ascii=False), flush=True)
    if args.open:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
