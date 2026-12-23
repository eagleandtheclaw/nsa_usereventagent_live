#!/usr/bin/python3
"""Sign periodic, root-owned UserEventAgent stack captures."""

import argparse
import datetime as dt
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time


ROOT = Path(os.environ.get("NSA_USEREVENTAGENT_ROOT", "/var/db/nsa_usereventagent"))
SIGNING_KEY = ROOT / "signing_key"
PUBLIC_KEY = ROOT / "signing_key.pub"
ARCHIVE = ROOT / "archive"
MANIFEST = ROOT / "manifest.jsonl"
STATUS = ROOT / "status.json"
CODE_HASHES = Path("/Library/Application Support/nsa_usereventagent/CODE_HASHES.json")
SAMPLE = "/usr/bin/sample"
PGREP = "/usr/bin/pgrep"
SSH_KEYGEN = "/usr/bin/ssh-keygen"
NAMESPACE = "nsa_usereventagent"
PROCESS_NAME = "UserEventAgent"
SAMPLE_TIMEOUT_SECONDS = 180
THREAD = re.compile(r"^\s+(\d+) Thread_\d+.*$")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256(value):
    return hashlib.sha256(value).hexdigest()


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def atomic_write(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp." + secrets.token_hex(8))
    fd = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(temporary), str(path))
        directory_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary.exists():
            temporary.unlink()


def append_manifest(item):
    line = canonical(item) + b"\n"
    fd = os.open(str(MANIFEST), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())


def last_manifest():
    if not MANIFEST.exists():
        return None
    with MANIFEST.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        if not size:
            return None
        handle.seek(max(0, size - 4096))
        tail = handle.read()
    lines = tail.splitlines(keepends=True)
    if not lines or (size > 4096 and len(lines) < 2):
        raise RuntimeError("manifest final record exceeds tail window")
    if size > 4096:
        lines = lines[1:]
    if not lines[-1].endswith(b"\n"):
        raise RuntimeError("manifest has an incomplete final record")
    return json.loads(lines[-1])


class TargetAbsent(RuntimeError):
    pass


def target_pids():
    result = subprocess.run([PGREP, "-x", PROCESS_NAME], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=60)
    pids = sorted({int(value) for value in result.stdout.split() if value.isdigit()})
    if result.returncode or not pids or any(pid <= 1 for pid in pids):
        raise TargetAbsent("no live " + PROCESS_NAME + " process was found")
    return pids


def extract_process(report, expected_pid):
    text = report.decode("utf-8", errors="strict")
    name = re.escape(PROCESS_NAME)
    expected_header = r"^Analysis of sampling %s \(pid %d\) every 100 milliseconds$" % (name, expected_pid)
    expected_process = r"^Process:\s+%s \[%d\]\s*$" % (name, expected_pid)
    if not re.search(expected_header, text, re.MULTILINE):
        raise RuntimeError("sample report does not target expected " + PROCESS_NAME + " PID")
    if not re.search(expected_process, text, re.MULTILINE):
        raise RuntimeError("sample report has no expected " + PROCESS_NAME + " process")
    if len(re.findall(r"^Process:", text, re.MULTILINE)) != 1:
        raise RuntimeError("sample report contains another process")
    graph = re.search(r"^Call graph:\s*$", text, re.MULTILINE)
    if graph is None:
        raise RuntimeError(PROCESS_NAME + " report has no call graph")
    remainder = text[graph.end():]
    end = re.search(r"^(?:Total number in stack|Sort by top of stack|Binary Images)\b.*:$",
                    remainder, re.MULTILINE)
    if end is None:
        raise RuntimeError(PROCESS_NAME + " call graph has no terminator")
    section = text[graph.start():graph.end() + end.start()].rstrip() + "\n"
    counts = [int(value) for value in re.findall(r"^\s+(\d+) Thread_\d+", section, re.MULTILINE)]
    if not counts or max(counts) < 1:
        raise RuntimeError(PROCESS_NAME + " call graph has no sampled threads")
    date_match = re.search(r"^Date/Time:\s+(.+)$", text, re.MULTILINE)
    return section, max(counts), date_match.group(1) if date_match else None


def sample_process(pid, temporary_directory):
    started_utc = utc_now()
    raw_path = Path(temporary_directory) / ("%s-%d.sample.txt" % (PROCESS_NAME, pid))
    command = [SAMPLE, str(pid), "1", "100", "-file", str(raw_path)]
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=SAMPLE_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("sample timed out for a " + PROCESS_NAME + " process") from exc
    if result.returncode:
        raise RuntimeError("sample failed for a " + PROCESS_NAME + " process (%d): %s" %
                           (result.returncode, result.stderr.decode(errors="replace")))
    raw = raw_path.read_bytes()
    section, sample_count, report_date = extract_process(raw, pid)
    section_bytes = section.encode("utf-8")
    return {
        "pid": pid,
        "sampled_at_utc": started_utc,
        "report_date": report_date,
        "num_samples": sample_count,
        "raw_target_report_sha256": sha256(raw),
        "section_sha256": sha256(section_bytes),
        "raw_target_report": raw.decode("utf-8"),
        "section": section,
    }


def sign(data):
    result = subprocess.run(
        [SSH_KEYGEN, "-Y", "sign", "-f", str(SIGNING_KEY), "-n", NAMESPACE],
        input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60,
    )
    if result.returncode:
        raise RuntimeError("ssh-keygen signing failed: " + result.stderr.decode(errors="replace"))
    return result.stdout.decode("ascii")


def set_status(**fields):
    if STATUS.exists():
        try:
            previous = json.loads(STATUS.read_text())
            previous.update(fields)
            fields = previous
        except (OSError, ValueError):
            pass
    fields["updated_at_utc"] = utc_now()
    atomic_write(STATUS, canonical(fields) + b"\n", mode=0o640)
    os.chown(str(STATUS), 0, 20)


def capture_once():
    prior = last_manifest()
    sequence = prior["sequence"] + 1 if prior else 1
    previous_hash = prior["body_sha256"] if prior else "0" * 64
    started_utc = utc_now()
    started_monotonic = time.monotonic()
    ARCHIVE.mkdir(mode=0o750, parents=True, exist_ok=True)
    pids = target_pids()
    instances = []
    with tempfile.TemporaryDirectory(prefix="capture-", dir=str(ROOT)) as temporary_directory:
        for pid in pids:
            instances.append(sample_process(pid, temporary_directory))
    body = {
        "schema": 1,
        "sequence": sequence,
        "previous_body_sha256": previous_hash,
        "capture_started_utc": started_utc,
        "capture_finished_utc": utc_now(),
        "elapsed_seconds": round(time.monotonic() - started_monotonic, 3),
        "target_process_name": PROCESS_NAME,
        "target_process_count": len(instances),
        "instances": instances,
        "collector_command": [SAMPLE, "<pid>", "1", "100", "-file"],
        "collector_uid": os.geteuid(),
        "collector_code_sha256": sha256(Path(__file__).read_bytes()),
    }
    body_bytes = canonical(body)
    body_hash = sha256(body_bytes)
    record = {"body": body, "body_sha256": body_hash, "signature": sign(body_bytes)}
    packed = lzma.compress(canonical(record) + b"\n", preset=6)
    filename = "%08d_%s.json.xz" % (sequence, secrets.token_hex(6))
    archive_path = ARCHIVE / filename
    atomic_write(archive_path, packed, mode=0o640)
    os.chown(str(archive_path), 0, 20)
    item = {
        "sequence": sequence,
        "filename": filename,
        "body_sha256": body_hash,
        "previous_body_sha256": previous_hash,
        "compressed_sha256": sha256(packed),
        "compressed_bytes": len(packed),
        "capture_started_utc": started_utc,
        "target_process_count": len(instances),
        "sample_counts": [instance["num_samples"] for instance in instances],
    }
    append_manifest(item)
    set_status(state="running", last_sequence=sequence, last_capture_utc=started_utc,
               last_capture_elapsed_seconds=body["elapsed_seconds"],
               target_process_count=len(instances), last_error=None)
    print(json.dumps(item, sort_keys=True), flush=True)
    return item


def ensure_root():
    if os.geteuid() != 0:
        raise SystemExit("capture requires root")
    ROOT.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.chmod(str(ROOT), 0o750)
    if not SIGNING_KEY.exists() or not PUBLIC_KEY.exists():
        raise RuntimeError("signing key missing; install the collector first")
    if not ARCHIVE.is_dir():
        raise RuntimeError("archive missing; install the collector first")
    if not CODE_HASHES.exists():
        raise RuntimeError("collector code hashes are missing")
    expected = json.loads(CODE_HASHES.read_text())["capture.py"]
    if sha256(Path(__file__).read_bytes()) != expected:
        raise RuntimeError("installed collector code hash mismatch")


DECIDER = Path("/Library/Application Support/nsa_shared/decider.py")
RETRY_RANGE = (60.0, 120.0)
_scheduler = None


def choose_gap(limits=None):
    """Next gap, picked with a decision model. A missing, altered or failing decider
    falls back to local randomness, so captures never stop."""
    global _scheduler
    try:
        if _scheduler is None:
            code = DECIDER.read_bytes()
            if sha256(code) != json.loads(CODE_HASHES.read_text())["decider.py"]:
                raise RuntimeError("shared decider code hash mismatch")
            module = {"__name__": "nsa_decider"}
            exec(compile(code, str(DECIDER), "exec"), module)
            _scheduler = module["Scheduler"](NAMESPACE, ROOT)
        return _scheduler.next_gap(limits)
    except Exception as exc:
        print("decider error: " + str(exc), file=sys.stderr, flush=True)
        floor, ceiling = limits or (60.0, 600.0)
        gap = round(secrets.SystemRandom().uniform(floor, ceiling), 3)
        return gap, {"gap_floor_seconds": floor, "gap_ceiling_seconds": ceiling, "jev_mixed": False,
                     "entropy_source": "os_urandom", "decision_log_error": "decider error: " + str(exc)[:160]}


def loop():
    ensure_root()
    while True:
        limits = None
        try:
            capture_once()
        except TargetAbsent:
            try:
                set_status(state="waiting", last_error=None, target_process_count=0)
            except Exception as status_exc:
                print("status error: " + str(status_exc), file=sys.stderr, flush=True)
        except Exception as exc:
            try:
                set_status(state="error", last_error=str(exc))
            except Exception as status_exc:
                print("status error: " + str(status_exc), file=sys.stderr, flush=True)
            print("capture error: " + str(exc), file=sys.stderr, flush=True)
            limits = RETRY_RANGE
        gap, details = choose_gap(limits)
        try:
            set_status(next_gap_seconds=gap, **details)
        except Exception as exc:
            print("status error: " + str(exc), file=sys.stderr, flush=True)
        time.sleep(gap)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["once", "loop"])
    args = parser.parse_args()
    ensure_root()
    if args.action == "once":
        capture_once()
    else:
        loop()


if __name__ == "__main__":
    main()
