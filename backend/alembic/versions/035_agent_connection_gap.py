"""add agent reporting gap threshold

Revision ID: 035
Revises: 034
"""

from alembic import op
import sqlalchemy as sa

revision = "035"
down_revision = "034"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("system_settings", sa.Column(
        "agent_connection_gap_hours", sa.Integer(), nullable=False, server_default="24",
    ))


def downgrade() -> None:
    op.drop_column("system_settings", "agent_connection_gap_hours")
