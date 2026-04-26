"""grant role_tuples (Chunk 11.7 Alembic A)

Revision ID: c11745701ab1
Revises: b0148e63e586
Create Date: 2026-04-25 23:55:00.000000

Chunk 11.7 Alembic A. Two-pass design (resolved 2026-04-25, Open Item 5).

Pass 1 (pre-flight scan; non-mutating):
- Iterate every Grant row with additional_metadata['roles'] non-empty.
- For each role_id in roles: check whether Group.id == role_id exists in the
  group table. Collect orphan map {grant_id: [orphan_role_ids]}.
- Don't modify any data.

Decision gate:
- If total orphans == 0 -> proceed to Pass 2 within the same migration call.
- If total orphans > 0 -> RAISE with full orphan map logged. Operator triages
  (deletes orphan entries from additional_metadata['roles'] manually OR
  investigates the data-quality issue). Re-run migration after triage.
- Why abort-on-orphans rather than skip-and-log: orphan Group.id references
  are not normal — they suggest data drift / referential issue. Auto-skipping
  silently could mask a real problem; aborting + surfacing it gives the
  operator the choice.

Pass 2 (mutation; only runs if Pass 1 clean):
- For each Grant row with additional_metadata['roles'] non-empty:
  - For each role_id in roles: SELECT (basegroup.subject, basegroup.action,
    group.subject_client_id, group.subject_object_id, group.subject_override)
    via Group JOIN BaseGroup. Build (namespace, action, encoded_object) triple
    via the same shape used by keto_client.encode_object.
  - Set additional_metadata['role_tuples'] = role_tuples list (preserve the
    original roles field unchanged for rollback safety through the bake-in
    window between Chunk 10 cutover and Chunk 11.8's Alembic B which drops
    the roles field).
- Idempotent: re-running after Pass-1-clean recomputes role_tuples
  deterministically. Skip Grants where role_tuples already matches what
  would be derived (cheap equality check).

Verification: post-migration, count grants with role_tuples non-empty ==
count of grants with roles non-empty; per-grant len(role_tuples) >=
len(roles) (>= because each Group.id maps to exactly one tuple, but
duplicate Group.ids would dedupe at the tuple level).
"""

import json
import logging

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = 'c11745701ab1'
down_revision = 'b0148e63e586'
branch_labels = None
depends_on = None


log = logging.getLogger(__name__)


def _encode_object(subject_client_id, subject_object_id, subject_override):
    """Mirror of lingvodoc.keto_client.encode_object's encoding shape:
    - subject_override=True -> '__all__'
    - compound (cid, oid)   -> '<cid>_<oid>'
    - single oid only       -> '<oid>'
    """
    if subject_override:
        return '__all__'
    if subject_client_id is not None and subject_object_id is not None:
        return f"{subject_client_id}_{subject_object_id}"
    if subject_object_id is not None:
        return str(subject_object_id)
    # Defensive: should not happen for well-formed Group rows. Surfaces as
    # a translation error (None namespace key in role_tuples — caller will
    # see it).
    return None


def upgrade():
    bind = op.get_bind()

    # ---- Pass 1: pre-flight scan -------------------------------------
    #
    # Find all Grant rows with non-empty additional_metadata['roles'];
    # for each role_id, check whether Group.id exists. Collect orphan
    # map. JSONB array unnest gives us per-grant per-role-id rows.

    orphan_rows = bind.execute(sa.text("""
        SELECT g.id AS grant_id, role_value
        FROM "grant" g,
             jsonb_array_elements_text(g.additional_metadata -> 'roles')
                 AS arr(role_value)
        WHERE g.additional_metadata ? 'roles'
          AND jsonb_typeof(g.additional_metadata -> 'roles') = 'array'
          AND jsonb_array_length(g.additional_metadata -> 'roles') > 0
          AND NOT EXISTS (
              SELECT 1 FROM "group" gp
              WHERE gp.id::text = arr.role_value
          )
    """)).fetchall()

    if orphan_rows:
        orphan_map = {}
        for grant_id, role_value in orphan_rows:
            orphan_map.setdefault(grant_id, []).append(role_value)
        msg_lines = [
            "[Chunk 11.7 Alembic A] Pass 1 (pre-flight) found %d orphan "
            "role_id reference(s) across %d grant(s):" % (
                len(orphan_rows), len(orphan_map))]
        for grant_id, role_ids in sorted(orphan_map.items()):
            msg_lines.append("  grant_id=%s orphan_role_ids=%r" % (
                grant_id, role_ids))
        msg_lines.append(
            "Aborting migration. Operator triage required: either delete "
            "the orphan role_ids from each grant's "
            "additional_metadata['roles'] manually OR investigate the "
            "data-quality issue that produced them, then re-run "
            "`alembic upgrade head`.")
        msg = "\n".join(msg_lines)
        log.error(msg)
        raise RuntimeError(msg)

    # ---- Pass 2: mutation pass ---------------------------------------
    #
    # For each grant with non-empty roles: derive role_tuples from
    # Group × BaseGroup join; write under additional_metadata['role_tuples'].
    # Skip if already populated identically.

    grants = bind.execute(sa.text("""
        SELECT id, additional_metadata
        FROM "grant"
        WHERE additional_metadata ? 'roles'
          AND jsonb_typeof(additional_metadata -> 'roles') = 'array'
          AND jsonb_array_length(additional_metadata -> 'roles') > 0
        ORDER BY id
    """)).fetchall()

    if not grants:
        log.info("[Chunk 11.7 Alembic A] No grants with non-empty roles; "
                 "no migration needed.")
        return

    log.info("[Chunk 11.7 Alembic A] Migrating %d grant(s) "
             "(Pass 1 found 0 orphans; proceeding to Pass 2).", len(grants))

    grants_migrated = 0
    grants_skipped_idempotent = 0

    for grant_id, am in grants:
        # am is dict (psycopg2 returns JSONB as dict by default in this stack)
        if am is None:
            continue
        role_ids = am.get('roles') or []
        if not role_ids:
            continue

        # Resolve role_ids to (namespace, action, encoded_object) triples.
        # One query per grant (small list — typically 8-32 ids).
        rows = bind.execute(sa.text("""
            SELECT bg.subject, bg.action,
                   gp.subject_client_id, gp.subject_object_id,
                   gp.subject_override,
                   gp.id::text AS gp_id
            FROM "group" gp
            JOIN basegroup bg ON bg.id = gp.base_group_id
            WHERE gp.id::text = ANY(:role_ids)
        """), {'role_ids': [str(r) for r in role_ids]}).fetchall()

        role_tuples = []
        for subject, action, sci, soi, override, _gp_id in rows:
            obj = _encode_object(sci, soi, override)
            if obj is None:
                # Defensive — see _encode_object docstring; skip + log.
                log.warning(
                    "[Chunk 11.7 Alembic A] grant_id=%s skipping role "
                    "with subject=%s action=%s (no encodable object)",
                    grant_id, subject, action)
                continue
            role_tuples.append([subject, action, obj])

        # Idempotency check: if role_tuples already matches what we'd
        # derive, skip the write. This makes the migration safe to re-run
        # on a Pass-1-clean state.
        existing = am.get('role_tuples')
        if existing == role_tuples:
            grants_skipped_idempotent += 1
            continue

        # Write role_tuples; preserve roles unchanged.
        new_am = dict(am)
        new_am['role_tuples'] = role_tuples

        bind.execute(sa.text("""
            UPDATE "grant"
            SET additional_metadata = CAST(:am AS jsonb)
            WHERE id = :gid
        """), {'am': json.dumps(new_am), 'gid': grant_id})
        grants_migrated += 1

    log.info(
        "[Chunk 11.7 Alembic A] Done. grants_migrated=%d "
        "grants_skipped_idempotent=%d total_processed=%d",
        grants_migrated, grants_skipped_idempotent, len(grants))


def downgrade():
    """Drop role_tuples key from all grants. Inverse of upgrade Pass 2.
    Pass 1 wasn't a mutation so no inverse needed."""
    bind = op.get_bind()
    bind.execute(sa.text("""
        UPDATE "grant"
        SET additional_metadata = additional_metadata - 'role_tuples'
        WHERE additional_metadata ? 'role_tuples'
    """))
