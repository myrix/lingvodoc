"""Permission grant / revoke helpers.

CHUNK 8 SKELETON (Keto migration plan, plans/2026_04_14_keto_permissions/).

This module is the consolidated entry point for all runtime grant /
revoke operations. Sibling of `acl.py` (which handles permission CHECKS).

**Status: skeleton (Chunk 8 helpers only, no Keto writes).**

- Chunk 8 lands these helpers as thin wrappers over the existing direct-ORM
  patterns. Call sites stay unchanged in this chunk; conversion is
  per-file in Chunk 8's execution sequence.
- Chunk 9 adds Keto write-through inside each helper body — see the
  `[CHUNK 9]` markers below for the insertion points.
- Chunk 8b dead code: `CreateBasegroup` (delete) + `AddUserToBasegroup`
  (convert to thin wrapper around `grant_user_permission_wildcard`) —
  not in this skeleton; see plan.md Chunk 8.

Design intent (preserves call-site behavior of legacy direct ORM):
- `grant_user_permission`: equivalent to the
  `if user not in group.users: group.users.append(user)` pattern,
  but takes a `BaseGroup` + `subject_id` (or `subject_override=True`)
  rather than an already-constructed `Group`. Creates the `Group` row
  if one doesn't exist for the (basegroup, subject_id) tuple.
- `grant_user_permissions_bulk`: bulk-insert form for the one
  Chunk-6-surveyed caller in `views/v2/sync.py:276` that uses
  `user_to_group_association.insert().values(...)`.
- `revoke_user_permission`: inverse of grant_user_permission. No-op if
  the grant doesn't exist (idempotent).
- `add_user_to_organization`: equivalent to
  `if user not in organization.users: organization.users.append(user)`.
- `remove_user_from_organization`: equivalent to
  `organization.users.remove(user)` with safe-no-op on absence.

NOT in scope here:
- Permission CHECKS (acl.py — `check_direct`, `check_keto`)
- Enumeration READS (Chunk 9.3 — Keto list helpers)
- The Chunk-9 Keto write-through bodies (placeholder comments only)
"""

from sqlalchemy.orm.exc import NoResultFound

from lingvodoc.models import (
    BaseGroup,
    DBSession,
    Group,
    Organization,
    User,
    user_to_group_association,
)


# ---------------------------------------------------------------------
# Grant / revoke — Group-based permissions
# ---------------------------------------------------------------------


def grant_user_permission(
    user, basegroup, subject_id=None, subject_override=False
):
    """Grant `user` the permission identified by `basegroup` on the
    resource identified by `subject_id` (or wildcard if
    `subject_override=True`).

    Behavior matches the legacy direct-ORM pattern:
        if user not in group.users: group.users.append(user)

    Group row is created on-demand if (basegroup, subject_id, override)
    doesn't already exist. Idempotent on the user_to_group_association
    side (no duplicate row if user already in group).

    Args:
        user: User instance.
        basegroup: BaseGroup instance.
        subject_id: tuple (cid, oid) for compound IDs, or int for
            single-int IDs (organization), or None when
            subject_override=True.
        subject_override: True for wildcard ("__all__" in Keto terms).

    Returns:
        The Group row (created or existing).
    """
    # --- SQL path (Chunk 8 body) ---

    if subject_override:
        group = (
            DBSession.query(Group)
            .filter_by(
                base_group_id=basegroup.id, subject_override=True
            )
            .first()
        )
        if group is None:
            group = Group(base_group_id=basegroup.id, subject_override=True)
            DBSession.add(group)
    else:
        if isinstance(subject_id, tuple):
            cid, oid = subject_id
        else:
            cid, oid = None, subject_id
        group = (
            DBSession.query(Group)
            .filter_by(
                base_group_id=basegroup.id,
                subject_client_id=cid,
                subject_object_id=oid,
            )
            .first()
        )
        if group is None:
            group = Group(
                base_group_id=basegroup.id,
                subject_client_id=cid,
                subject_object_id=oid,
            )
            DBSession.add(group)

    if user not in group.users:
        group.users.append(user)

    # --- [CHUNK 9] Keto mirror placeholder ---
    # obj = ALL if subject_override else encode_object(subject_id)
    # keto_client.write_tuples([
    #     (basegroup.subject, obj, basegroup.action, user.id)
    # ])

    return group


def grant_user_permissions_bulk(entries):
    """Bulk-insert variant for the one Chunk-6-surveyed raw-SQL caller in
    `views/v2/sync.py:276`.

    `entries`: iterable of (user_id, group_id) pairs matching the
    current raw-SQL insert's shape.

    Preserves bulk efficiency (single multi-row insert).
    """
    # --- SQL path (Chunk 8 body) ---

    rows = [{"user_id": uid, "group_id": gid} for (uid, gid) in entries]
    if rows:
        DBSession.execute(user_to_group_association.insert().values(rows))

    # --- [CHUNK 9] Keto mirror placeholder ---
    # Translate (user_id, group_id) pairs into Keto tuple shapes. Need to
    # look up the basegroup + subject_id for each group_id. Pre-fetch
    # groups in bulk to avoid N+1.
    # keto_client.write_tuples(keto_tuples_for(entries))


def revoke_user_permission(
    user, basegroup, subject_id=None, subject_override=False
):
    """Inverse of `grant_user_permission`. No-op if the grant doesn't
    exist (idempotent).
    """
    # --- SQL path (Chunk 8 body) ---

    if subject_override:
        group = (
            DBSession.query(Group)
            .filter_by(
                base_group_id=basegroup.id, subject_override=True
            )
            .first()
        )
    else:
        if isinstance(subject_id, tuple):
            cid, oid = subject_id
        else:
            cid, oid = None, subject_id
        group = (
            DBSession.query(Group)
            .filter_by(
                base_group_id=basegroup.id,
                subject_client_id=cid,
                subject_object_id=oid,
            )
            .first()
        )

    if group is not None and user in group.users:
        group.users.remove(user)

    # --- [CHUNK 9] Keto mirror placeholder ---
    # obj = ALL if subject_override else encode_object(subject_id)
    # keto_client.delete_tuple(basegroup.subject, obj, basegroup.action, user.id)


# ---------------------------------------------------------------------
# Org membership helpers (parallel to the group helpers)
# ---------------------------------------------------------------------


def add_user_to_organization(user, organization):
    """Add `user` to `organization.users`, idempotent.

    Behavior matches the legacy direct-ORM pattern:
        if user not in organization.users: organization.users.append(user)
    """
    # --- SQL path (Chunk 8 body) ---

    if user not in organization.users:
        organization.users.append(user)

    # --- [CHUNK 9] Keto mirror placeholder ---
    # keto_client.write_tuples([
    #     ('organization', str(organization.id), 'members', user.id)
    # ])


def remove_user_from_organization(user, organization):
    """Remove `user` from `organization.users`. No-op if not a member."""
    # --- SQL path (Chunk 8 body) ---

    if user in organization.users:
        organization.users.remove(user)

    # --- [CHUNK 9] Keto mirror placeholder ---
    # keto_client.delete_tuple(
    #     'organization', str(organization.id), 'members', user.id)


# ---------------------------------------------------------------------
# Convenience for the Chunk 8 AddUserToBasegroup wrapper conversion
# (kept thin per Chunk 8 plan; see plan.md "Reconsidered: ...")
# ---------------------------------------------------------------------


def grant_user_permission_wildcard(user_id, subject, action):
    """Grant `user_id` the wildcard permission for (subject, action).

    Used by the Chunk-8 thin-wrapper conversion of `AddUserToBasegroup`
    GraphQL mutation. Looks up the basegroup by (subject, action) and
    delegates to `grant_user_permission(..., subject_override=True)`.

    Raises NoResultFound if no basegroup matches.
    """
    user = DBSession.query(User).filter_by(id=user_id).one()
    basegroup = (
        DBSession.query(BaseGroup)
        .filter_by(subject=subject, action=action)
        .one()
    )
    grant_user_permission(user, basegroup, subject_override=True)
