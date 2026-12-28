"""Local PCAP storage and CICFlowMeter extraction."""
import csv
import hashlib
import shutil
import subprocess
from pathlib import Path

from fastapi import HTTPException, UploadFile

from backend.app.core.config import settings

_CHUNK_BYTES = 1024 * 1024
_ALLOWED_SUFFIXES = {".pcap", ".pcapng", ".pcap_iscx"}
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
}


def storage_root() -> Path:
    root = Path(settings.data_dir).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def validate_capture_header(filename: str, header: bytes) -> str:
    safe_name = filename.replace("\\", "/").rsplit("/", 1)[-1]
    suffix = Path(safe_name).suffix.lower()
    if suffix not in _ALLOWED_SUFFIXES:
        raise HTTPException(status_code=415, detail="Supported captures are .pcap, .pcapng and .pcap_ISCX")
    if header not in _PCAP_MAGICS:
        raise HTTPException(status_code=400, detail="The file does not have a recognized PCAP/PCAPNG header")
    return "pcapng" if header == b"\x0a\x0d\x0d\x0a" else "pcap"


async def store_pcap_upload(upload: UploadFile, owner_id: int, capture_id: str) -> tuple[Path, str, int, str]:
    """Stream uploaded capture to private local storage while calculating SHA-256."""
    original_name = (upload.filename or "capture.pcap").replace("\\", "/").rsplit("/", 1)[-1]
    suffix = Path(original_name).suffix.lower()
    if suffix not in _ALLOWED_SUFFIXES:
        raise HTTPException(status_code=415, detail="Supported captures are .pcap, .pcapng and .pcap_ISCX")

    directory = storage_root() / "raw" / str(owner_id)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination = directory / f"{capture_id}{suffix}"
    digest = hashlib.sha256()
    size = 0
    header = b""
    limit = settings.max_pcap_upload_mb * 1024 * 1024

    try:
        with destination.open("xb") as output:
            while True:
                chunk = await upload.read(_CHUNK_BYTES)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise HTTPException(
                        status_code=413,
                        detail=f"PCAP upload exceeds the {settings.max_pcap_upload_mb} MB limit",
                    )
                if len(header) < 4:
                    header += chunk[: 4 - len(header)]
                digest.update(chunk)
                output.write(chunk)
    except Exception:
        destination.unlink(missing_ok=True)
        raise

    if size == 0:
        destination.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="The uploaded capture is empty")
    try:
        validate_capture_header(original_name, header)
    except Exception:
        destination.unlink(missing_ok=True)
        raise

    destination.chmod(0o600)
    return destination, original_name, size, digest.hexdigest()


def extract_pcap_to_csv(capture_path: Path, output_path: Path) -> tuple[int, list[str]]:
    """Run CICFlowMeter: cicflowmeter -f INPUT.pcap -c OUTPUT.csv."""
    executable = shutil.which(settings.cicflowmeter_bin)
    if not executable:
        raise HTTPException(
            status_code=503,
            detail="CICFlowMeter is not installed or not on PATH. Install requirements.txt and restart the API.",
        )

    output_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    command = [executable, "-f", str(capture_path), "-c", str(output_path)]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=settings.pcap_processing_timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        output_path.unlink(missing_ok=True)
        raise HTTPException(status_code=504, detail="PCAP processing exceeded the configured timeout") from exc
    except OSError as exc:
        output_path.unlink(missing_ok=True)
        raise HTTPException(status_code=503, detail=f"Could not start CICFlowMeter: {exc}") from exc

    if completed.returncode != 0:
        output_path.unlink(missing_ok=True)
        detail = (completed.stderr or completed.stdout or "CICFlowMeter failed")[-1200:]
        raise HTTPException(status_code=422, detail=f"PCAP extraction failed: {detail}")
    if not output_path.is_file() or output_path.stat().st_size == 0:
        raise HTTPException(status_code=422, detail="CICFlowMeter produced no flow CSV")

    try:
        with output_path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.reader(handle)
            columns = [value.strip() for value in next(reader)]
            if not columns or any(not value for value in columns):
                raise ValueError("CSV has empty column names")
            if len(columns) > 200 or len(set(columns)) != len(columns):
                raise ValueError("CSV has too many or duplicate columns")
            flow_count = 0
            for row in reader:
                if row and any(value.strip() for value in row):
                    flow_count += 1
                    if flow_count > settings.max_pcap_flows:
                        raise HTTPException(
                            status_code=413,
                            detail=f"Extracted flows exceed the {settings.max_pcap_flows:,} flow limit",
                        )
    except StopIteration as exc:
        raise HTTPException(status_code=422, detail="CICFlowMeter produced an empty CSV") from exc
    except (OSError, UnicodeDecodeError, csv.Error, ValueError) as exc:
        raise HTTPException(status_code=422, detail=f"Could not validate extracted flow CSV: {exc}") from exc

    if flow_count == 0:
        raise HTTPException(status_code=422, detail="The capture contained no extractable network flows")
    output_path.chmod(0o600)
    return flow_count, columns


def remove_capture_files(raw_path: str | Path, flows_path: str | Path) -> None:
    """Delete only server-managed files within DATA_DIR."""
    root = storage_root()
    for candidate in (raw_path, flows_path):
        path = Path(candidate).expanduser().resolve()
        if path.is_relative_to(root):
            path.unlink(missing_ok=True)
