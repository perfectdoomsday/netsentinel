# Local network capture data

Private captures managed by the application are stored under `DATA_DIR`:

- `raw/<owner_id>/` contains original PCAP/PCAPNG files.
- `processed/<owner_id>/` contains CICFlowMeter flow CSVs.

Do not commit packet captures or derived flow CSVs. The authenticated PCAP API manages ownership, processing and deletion.
