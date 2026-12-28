import asyncio
import io
from pathlib import Path
from types import SimpleNamespace

import pandas as pd
import pytest
from fastapi import HTTPException
from starlette.datastructures import UploadFile as StarletteUploadFile

from backend.app.core.config import settings
from backend.app.services import pcap
from backend.app.services.intrusion import _align_model_features, _feature_key


def test_validate_classic_pcap_and_pcapng_headers():
    assert pcap.validate_capture_header("capture.pcap", b"\xd4\xc3\xb2\xa1") == "pcap"
    assert pcap.validate_capture_header("capture.pcapng", b"\x0a\x0d\x0d\x0a") == "pcapng"
    assert pcap.validate_capture_header("capture.pcap_ISCX", b"\xa1\xb2\x3c\x4d") == "pcap"


def test_validate_rejects_wrong_extension_and_header():
    with pytest.raises(HTTPException) as wrong_extension:
        pcap.validate_capture_header("capture.csv", b"\xd4\xc3\xb2\xa1")
    assert wrong_extension.value.status_code == 415
    with pytest.raises(HTTPException) as wrong_header:
        pcap.validate_capture_header("capture.pcap", b"NOPE")
    assert wrong_header.value.status_code == 400


def test_store_upload_streams_file_and_hashes_it(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_dir", str(tmp_path))
    monkeypatch.setattr(settings, "max_pcap_upload_mb", 1)
    payload = b"\xd4\xc3\xb2\xa1" + (b"packet-bytes" * 10)
    upload = StarletteUploadFile(filename="Friday-WorkingHours.pcap_ISCX", file=io.BytesIO(payload))
    path, name, size, digest = asyncio.run(pcap.store_pcap_upload(upload, 42, "abc123"))
    assert path.read_bytes() == payload
    assert name == "Friday-WorkingHours.pcap_ISCX"
    assert size == len(payload)
    assert len(digest) == 64
    assert path.parent == tmp_path / "raw" / "42"


def test_store_upload_enforces_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_dir", str(tmp_path))
    monkeypatch.setattr(settings, "max_pcap_upload_mb", 1)
    payload = b"\xd4\xc3\xb2\xa1" + (b"x" * (1024 * 1024))
    upload = StarletteUploadFile(filename="big.pcap", file=io.BytesIO(payload))
    with pytest.raises(HTTPException) as too_large:
        asyncio.run(pcap.store_pcap_upload(upload, 42, "large"))
    assert too_large.value.status_code == 413
    assert not (tmp_path / "raw" / "42" / "large.pcap").exists()


def test_extractor_calls_documented_cicflowmeter_command(tmp_path, monkeypatch):
    capture = tmp_path / "sample.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1")
    output = tmp_path / "sample.csv"
    monkeypatch.setattr(pcap.shutil, "which", lambda _: "/usr/bin/cicflowmeter")

    def fake_run(command, **kwargs):
        assert command == ["/usr/bin/cicflowmeter", "-f", str(capture), "-c", str(output)]
        output.write_text(
            "Flow Duration,Tot Fwd Pkts,Flow Bytes/s\n100,2,300\n200,4,600\n",
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(pcap.subprocess, "run", fake_run)
    monkeypatch.setattr(settings, "pcap_processing_timeout_seconds", 10)
    monkeypatch.setattr(settings, "max_pcap_flows", 100)
    rows, columns = pcap.extract_pcap_to_csv(capture, output)
    assert rows == 2
    assert columns == ["Flow Duration", "Tot Fwd Pkts", "Flow Bytes/s"]


def test_extractor_reports_missing_binary(tmp_path, monkeypatch):
    monkeypatch.setattr(pcap.shutil, "which", lambda _: None)
    with pytest.raises(HTTPException) as missing:
        pcap.extract_pcap_to_csv(tmp_path / "input.pcap", tmp_path / "out.csv")
    assert missing.value.status_code == 503


def test_extractor_rejects_empty_csv(tmp_path, monkeypatch):
    capture = tmp_path / "sample.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1")
    output = tmp_path / "sample.csv"
    monkeypatch.setattr(pcap.shutil, "which", lambda _: "/usr/bin/cicflowmeter")

    def fake_run(command, **kwargs):
        Path(command[-1]).write_text("Flow Duration,Tot Fwd Pkts\n", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(pcap.subprocess, "run", fake_run)
    with pytest.raises(HTTPException) as empty:
        pcap.extract_pcap_to_csv(capture, output)
    assert empty.value.status_code == 422


def test_feature_aliases_align_python_cicflowmeter_to_cic_ids_headers():
    assert _feature_key("Tot Fwd Pkts") == _feature_key("Total Fwd Packets")
    assert _feature_key("flow_byts_s") == _feature_key("Flow Bytes/s")
    frame = pd.DataFrame({"flow_duration": [10, 20], "tot_fwd_pkts": [2, 4], "flow_byts_s": [5, 9]})
    aligned = _align_model_features(
        frame,
        ["Flow Duration", "Total Fwd Packets", "Flow Bytes/s"],
        minimum_coverage=0.8,
    )
    assert list(aligned.columns) == ["Flow Duration", "Total Fwd Packets", "Flow Bytes/s"]
    assert aligned.iloc[1].tolist() == [20, 4, 9]


def test_feature_alignment_rejects_incompatible_model_schema():
    frame = pd.DataFrame({"source_ip": ["10.0.0.1"], "destination_ip": ["10.0.0.2"]})
    with pytest.raises(HTTPException) as mismatch:
        _align_model_features(frame, ["Flow Duration", "Total Fwd Packets"], minimum_coverage=0.8)
    assert mismatch.value.status_code == 422



def test_more_python_cicflowmeter_field_aliases_match_cic_ids_names():
    pairs = [
        ("pkt_size_avg", "Average Packet Size"),
        ("fwd_header_len", "Fwd Header Length"),
        ("bwd_header_len", "Bwd Header Length"),
        ("fwd_iat_tot", "Fwd IAT Total"),
        ("bwd_iat_tot", "Bwd IAT Total"),
        ("fwd_act_data_pkts", "Act Data Pkt Fwd"),
        ("fin_flag_cnt", "FIN Flag Count"),
        ("syn_flag_cnt", "SYN Flag Count"),
    ]
    for extractor_name, labelled_name in pairs:
        assert _feature_key(extractor_name) == _feature_key(labelled_name)
