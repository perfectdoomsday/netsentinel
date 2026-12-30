"""Add local PCAP capture metadata and link detection runs.

Revision ID: 0002_pcap_captures
Revises: 0001_initial
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_pcap_captures"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("pcap_captures"):
        op.create_table(
            "pcap_captures",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("filename", sa.String(length=255), nullable=False),
            sa.Column("raw_path", sa.String(length=1024), nullable=False),
            sa.Column("flows_path", sa.String(length=1024), nullable=False),
            sa.Column("file_size_bytes", sa.BigInteger(), nullable=False),
            sa.Column("sha256", sa.String(length=64), nullable=False),
            sa.Column("flow_count", sa.Integer(), nullable=False),
            sa.Column("column_count", sa.Integer(), nullable=False),
            sa.Column("columns_json", sa.JSON(), nullable=False),
            sa.Column("status", sa.String(length=20), nullable=False, server_default="Processed"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )

    inspector = sa.inspect(bind)
    indexes = {item["name"] for item in inspector.get_indexes("pcap_captures")}
    for name, column in (
        ("ix_pcap_captures_owner_id", "owner_id"),
        ("ix_pcap_captures_sha256", "sha256"),
        ("ix_pcap_captures_created_at", "created_at"),
    ):
        if name not in indexes:
            op.create_index(name, "pcap_captures", [column])

    inspector = sa.inspect(bind)
    columns = {item["name"] for item in inspector.get_columns("detection_runs")}
    indexes = {item["name"] for item in inspector.get_indexes("detection_runs")}
    if "pcap_capture_id" not in columns:
        with op.batch_alter_table("detection_runs") as batch:
            batch.add_column(sa.Column("pcap_capture_id", sa.Integer(), nullable=True))
            batch.create_foreign_key(
                "fk_detection_runs_pcap_capture_id",
                "pcap_captures",
                ["pcap_capture_id"],
                ["id"],
                ondelete="SET NULL",
            )
    if "ix_detection_runs_pcap_capture_id" not in indexes:
        op.create_index("ix_detection_runs_pcap_capture_id", "detection_runs", ["pcap_capture_id"])


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if inspector.has_table("detection_runs"):
        columns = {item["name"] for item in inspector.get_columns("detection_runs")}
        if "pcap_capture_id" in columns:
            with op.batch_alter_table("detection_runs") as batch:
                indexes = {item["name"] for item in inspector.get_indexes("detection_runs")}
                if "ix_detection_runs_pcap_capture_id" in indexes:
                    batch.drop_index("ix_detection_runs_pcap_capture_id")
                foreign_keys = inspector.get_foreign_keys("detection_runs")
                fk = next(
                    (item["name"] for item in foreign_keys if item.get("constrained_columns") == ["pcap_capture_id"]),
                    None,
                )
                if fk:
                    batch.drop_constraint(fk, type_="foreignkey")
                batch.drop_column("pcap_capture_id")
    inspector = sa.inspect(bind)
    if inspector.has_table("pcap_captures"):
        for index in inspector.get_indexes("pcap_captures"):
            if index["name"] in {
                "ix_pcap_captures_owner_id",
                "ix_pcap_captures_sha256",
                "ix_pcap_captures_created_at",
            }:
                op.drop_index(index["name"], table_name="pcap_captures")
        op.drop_table("pcap_captures")
