"""drop legacy permission tables (post-Keto cutover)

Revision ID: k4t0dr0plegacy
Revises: c11800b0d000
Create Date: 2026-04-26 19:30:00.000000

Chunk 12 — final cleanup. Drops the four legacy permission tables.

Prerequisites: Chunks 11.7 (Alembic A: role_tuples copy), 11.8 (Alembic
B: drop grant.additional_metadata['roles']), 11.5 (dispatch refactor),
11.9 (REST traversal-ACL refactor) all complete; production has been on
`[keto] enabled = true` for ≥7 days clean operation.

After this migration, BaseGroup / Group / user_to_group_association /
organization_to_group_association no longer exist. The post-Chunk-12
code removed the corresponding ORM classes from `lingvodoc.models` and
all live callers route through Keto via permissions.py + acl.py.

WARNING: One-way migration. Downgrade recreates the empty tables but
cannot reconstruct data. If a rollback is needed for Keto-related
issues post-cutover, restore from a pre-Chunk-12 backup per
`reference/restore_from_backup.md` — the Chunk 10 config-flag rollback
(`[keto] enabled = false`) is no longer functional post-Chunk-12 (the
code that the flag-false branch routes to is deleted).

"""

# revision identifiers, used by Alembic.
revision = 'k4t0dr0plegacy'
down_revision = 'c11800b0d000'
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
