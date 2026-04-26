"""drop grant.additional_metadata['roles'] (Chunk 11.8 Alembic B)

Revision ID: c11800b0d000
Revises: c11745701ab1
Create Date: 2026-04-26 12:30:00.000000

Chunk 11.8 Alembic B. One-way data migration that removes the legacy
`additional_metadata['roles']` field from every Grant row.

Background:
- Chunk 11.7 Alembic A added `additional_metadata['role_tuples']`
  alongside the legacy `additional_metadata['roles']` (Group.id ints).
- Through the Chunk 10 → 11.8 bake-in window, both fields were maintained
  in lockstep so cutover-rollback (`[keto] enabled = false`) could fall
  back to the legacy code reading `roles`.
- Post-bake-in (Chunk 11.8 lands), the handlers stop touching `roles`
  entirely. This migration cleans up the now-stale field from data.

Idempotent: running on data without `roles` keys is a no-op.

One-way: drops historical Group.id references that can't be reconstructed
without the BaseGroup/Group tables (which are dropped in Chunk 12).

Operator note: APPLY ONLY post-cutover-bake-in (≥7 days clean
operation under `[keto] enabled = true`). Pre-bake-in application
narrows the rollback path: with `roles` gone, reverting cutover via
`enabled = false` would require restoring `roles` from `role_tuples`
+ basegroup-name lookup before the legacy code reads run.
"""

import json
import logging

from alembic import op
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

revision = 'c11800b0d000'
down_revision = 'c11745701ab1'
branch_labels = None
depends_on = None

log = logging.getLogger('alembic.runtime.migration.chunk_11_8.alembic_b')


def upgrade():
    """Drop additional_metadata['roles'] from every Grant row.

    Iterates Grant rows, pops 'roles' from additional_metadata if present,
    flags the JSONB column modified, commits.
    """
    bind = op.get_bind()
    Session = sessionmaker(bind=bind)
    session = Session()

    # Use raw SQL for the iteration to avoid ORM-class import (which would
    # need lingvodoc.models import at migration time — fragile in
    # multi-revision contexts).
    grants = session.execute(
        sa.text(
            'SELECT id, additional_metadata '
            'FROM "grant" '
            "WHERE additional_metadata ? 'roles'"
        )
    ).fetchall()

    log.info('[Chunk 11.8 Alembic B] %d grants have legacy `roles` field; '
             'dropping...', len(grants))

    cleaned = 0
    for grant_id, am in grants:
        if am is None:
            continue
        if 'roles' in am:
            del am['roles']
            session.execute(
                sa.text(
                    'UPDATE "grant" SET additional_metadata = CAST(:am AS jsonb) '
                    "WHERE id = :grant_id"
                ),
                {'am': json.dumps(am), 'grant_id': grant_id})
            cleaned += 1

    log.info('[Chunk 11.8 Alembic B] cleaned %d grants; verifying 0 grants '
             'still have `roles`...', cleaned)
    remaining = session.execute(
        sa.text(
            'SELECT COUNT(*) FROM "grant" WHERE additional_metadata ? '
            "'roles'"
        )
    ).scalar()
    if remaining > 0:
        raise RuntimeError(
            f'[Chunk 11.8 Alembic B] post-migration verification failed: '
            f'{remaining} grants still have `roles` key. Aborting.'
        )

    log.info('[Chunk 11.8 Alembic B] complete: %d grants cleaned, 0 '
             'remaining with `roles`.', cleaned)
    session.commit()


def downgrade():
    """One-way migration; no automatic downgrade.

    To roll back, reverse to Alembic A revision (c11745701ab1) — Alembic
    A re-populates `roles` from `role_tuples` (best-effort: requires the
    BaseGroup table still present). After Chunk 12 alembic-drop removes
    BaseGroup, downgrade is no longer recoverable.
    """
    raise NotImplementedError(
        "Chunk 11.8 Alembic B is a one-way data migration. "
        "To roll back, reverse to revision c11745701ab1 (Alembic A) — "
        "but only while BaseGroup table is still present (pre-Chunk-12). "
        "After Chunk 12 alembic-drop, no automatic recovery is possible."
    )
