"""drop legacy permission tables (post-Keto cutover)

Revision ID: k4t0dr0plegacy
Revises: b0148e63e586
Create Date: 2026-04-24 00:00:00.000000

DRAFT — to be applied as the final step of Chunk 12 (committed removal),
ONLY after Chunks 7.5, 7.9, 8, 9, 9.3, 9.5, 10, 11 are complete and
production has been on Keto for the bake-in period.

Dropping the four legacy permission tables that have been carried via
dual-write since Chunk 9 but no longer have any reader in code (per Chunk
9.5 runtime poisoning verification clean run + Chunk 11 shadow window
zero-mismatch criterion).

WARNING: Downgrade is structural-only — recreates the empty tables.
Cannot reconstruct dropped data. If a rollback is needed for Keto-
related issues, see the Chunk 10 config-flag rollback (sub-minute
mitigation via [keto] enabled = false), NOT this alembic downgrade.

"""

# revision identifiers, used by Alembic.
revision = 'k4t0dr0plegacy'
down_revision = 'b0148e63e586'
branch_labels = None
depends_on = None

from alembic import op
import sqlalchemy as sa


def upgrade():
    # Order matters: drop association tables first (FK references),
    # then drop Group (FK reference into BaseGroup), then BaseGroup.
    # CASCADE is added defensively in case any leftover dependents exist
    # from Chunk 7.9b discovery — runtime poisoning (9.5) should have
    # already surfaced and removed all dependents.

    op.execute("DROP TABLE IF EXISTS user_to_group_association CASCADE")
    op.execute("DROP TABLE IF EXISTS organization_to_group_association CASCADE")
    op.execute('DROP TABLE IF EXISTS "group" CASCADE')   # quoted: SQL reserved word
    op.execute("DROP TABLE IF EXISTS basegroup CASCADE")


def downgrade():
    # Recreates the schema (empty). Does NOT restore data — for that,
    # restore from the pre-Chunk-12 backup (per backup runbook in
    # reference/restore_from_backup.md, Chunk 12).
    #
    # Schema mirrors models.py BaseGroup / Group / association tables
    # as of pre-Chunk-12 state. Hand-translated from the SQLAlchemy
    # declarations to avoid coupling this downgrade to live model code
    # that won't exist post-upgrade.

    op.create_table(
        'basegroup',
        sa.Column('id', sa.BigInteger(), primary_key=True),
        sa.Column('name', sa.UnicodeText(), nullable=False),
        sa.Column('subject', sa.UnicodeText(), nullable=False),
        sa.Column('action', sa.UnicodeText(), nullable=False),
        sa.Column('dictionary_default', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('perspective_default', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('created_at', sa.DateTime(), nullable=False),
    )

    op.create_table(
        'group',
        sa.Column('id', sa.dialects.postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column('base_group_id', sa.BigInteger(), sa.ForeignKey('basegroup.id'), nullable=False),
        sa.Column('subject_client_id', sa.BigInteger()),
        sa.Column('subject_object_id', sa.BigInteger()),
        sa.Column('subject_override', sa.Boolean(), server_default=sa.false()),
        sa.Column('created_at', sa.DateTime(), nullable=False),
    )

    op.create_table(
        'user_to_group_association',
        sa.Column('user_id', sa.BigInteger(), sa.ForeignKey('user.id')),
        sa.Column('group_id', sa.dialects.postgresql.UUID(as_uuid=True), sa.ForeignKey('group.id')),
    )

    op.create_table(
        'organization_to_group_association',
        sa.Column('organization_id', sa.BigInteger(), sa.ForeignKey('organization.id')),
        sa.Column('group_id', sa.dialects.postgresql.UUID(as_uuid=True), sa.ForeignKey('group.id')),
    )
