import hashlib
from pathlib import Path

from backend.app.api.v1 import pcap as pcap_api


def test_pcap_process_list_download_and_delete(client, register_user, tmp_path, monkeypatch):
    token = register_user()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    raw_dir = tmp_path / "raw" / "1"
    flows_dir = tmp_path / "processed" / "1"
    raw_dir.mkdir(parents=True)
    flows_dir.mkdir(parents=True)

    async def fake_store(upload, owner_id, capture_id):
        assert owner_id == 1
        raw = raw_dir / f"{capture_id}.pcap"
        raw.write_bytes(b"pcap-test")
        return raw, "sample.pcap", 9, hashlib.sha256(b"pcap-test").hexdigest()

    def fake_extract(raw, output):
        output.write_text("Flow Duration,Total Fwd Packets\n100,2\n200,4\n", encoding="utf-8")
        return 2, ["Flow Duration", "Total Fwd Packets"]

    monkeypatch.setattr(pcap_api, "storage_root", lambda: tmp_path)
    monkeypatch.setattr(pcap_api, "store_pcap_upload", fake_store)
    monkeypatch.setattr(pcap_api, "extract_pcap_to_csv", fake_extract)
    monkeypatch.setattr(
        pcap_api,
        "remove_capture_files",
        lambda raw, flows: (Path(raw).unlink(missing_ok=True), Path(flows).unlink(missing_ok=True)),
    )

    response = client.post(
        "/api/v1/pcap/process",
        headers=headers,
        files={"file": ("sample.pcap", b"\xd4\xc3\xb2\xa1", "application/octet-stream")},
    )
    assert response.status_code == 201, response.text
    capture = response.json()
    assert capture["flow_count"] == 2
    assert capture["filename"] == "sample.pcap"
    capture_id = capture["id"]

    listing = client.get("/api/v1/pcap", headers=headers)
    assert listing.status_code == 200
    assert listing.json()["items"][0]["id"] == capture_id

    flow_file = client.get(f"/api/v1/pcap/{capture_id}/flows", headers=headers)
    assert flow_file.status_code == 200
    assert "Flow Duration" in flow_file.text

    removed = client.delete(f"/api/v1/pcap/{capture_id}", headers=headers)
    assert removed.status_code == 204
