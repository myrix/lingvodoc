"""Permission grant / revoke helpers.

Chunk 8 + Chunk 9 of the Keto migration plan (plans/2026_04_14_keto_permissions/).

This module is the consolidated entry point for all runtime grant /
revoke operations. Sibling of `acl.py` (which handles permission CHECKS).

**Status: Chunk 8 structural + Chunk 9 Keto write-through landed.**

Each helper performs its legacy SQL work first, then mirrors to Keto
via `keto_client`. Keto failures are LOGGED, not raised — permission
grants must not break if Keto is unavailable. Drift surfaces in Chunk
11 shadow mode and is cleaned up by Chunk 11 reconcile_keto.py.

Design intent (preserves call-site behavior of legacy direct ORM):
- `grant_user_permission`: equivalent to the
  `if user not in group.users: group.users.append(user)` pattern,
  but takes a `BaseGroup` + `subject_id` (or `subject_override=True`)
  rather than an already-constructed `Group`. Creates the `Group` row
  if one doesn't exist for the (basegroup, subject_id) tuple.
- `grant_user_permissions_bulk`: bulk-insert form for the one
  Chunk-6-surveyed caller in `views/v2/sync.py:276`.
- `revoke_user_permission`: inverse of grant_user_permission. No-op if
  the grant doesn't exist (idempotent).
- `add_user_to_organization` / `remove_user_from_organization`:
  organization membership ops; Keto mirror uses the `organization`
  namespace with `members` relation.

NOT in scope here:
- Permission CHECKS (acl.py — `check_direct`, `check_keto`)
- Enumeration READS (Chunk 9.3 — Keto list helpers)
"""

import logging

from sqlalchemy.orm.exc import NoResultFound

from lingvodoc import keto_client
from lingvodoc.keto_client import ALL, encode_object
from lingvodoc.models import (
    BaseGroup,
    DBSession,
    Group,
    Organization,
    User,
    user_to_group_association,
)

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------
# Role catalog (Chunk 9.3) — bidirectional map for legacy-compat roles_ids
# wire format during the Approach-A dual-format transition release.
# ---------------------------------------------------------------------
#
# Keys are `{subject}_{action}` — unique per basegroup in the frozen
# basegroup table (33 entries). Values are basegroup.id (sparse integer,
# autoincrement from the original seed).
#
# Hand-curated (not DB-derived at runtime): basegroup is frozen; the
# mapping doesn't change. Lifts the legacy `roles_ids: [Int]` wire
# format onto its relation-name counterpart used by the
# `roles_names: [String]` wire format introduced in Chunk 9.3.
#
# Regenerate with:
#   psql -d lingvodoc -tAc "
#     SELECT subject || '_' || action || ' -> ' || id
#     FROM basegroup ORDER BY id;"
#
# Lifecycle per plan.md Chunk 9.3:
# - Transition release: both `roles_ids` (via this catalog) and
#   `roles_names` wire formats work; this catalog is consulted only
#   when the legacy `roles_ids` path is used.
# - Cleanup release (post-Chunk-12): catalog deleted; `roles_ids`
#   removed entirely; `roles_names` is the only wire format.
ROLE_CATALOG = {
    'dictionary_create':                    1,
    'language_create':                      2,
    'organization_create':                  3,
    'translation_string_create':            4,
    'language_edit':                        5,
    'language_delete':                      6,
    'dictionary_delete':                    7,
    'perspective_delete':                   8,
    'edit_user_edit':                       9,
    'dictionary_edit':                     10,
    'dictionary_role_view':                11,
    'perspective_role_view':               12,
    'approve_entities_view':               13,
    'dictionary_role_create':              14,
    'perspective_role_create':             15,
    'perspective_role_delete':             16,
    'dictionary_role_delete':              17,
    'organization_edit':                   18,
    'perspective_create':                  19,
    'perspective_edit':                    20,
    'lexical_entries_and_entities_create': 21,
    'lexical_entries_and_entities_view':   22,
    'approve_entities_create':             23,
    'approve_entities_delete':             24,
    'merge_create':                        25,
    'lexical_entries_and_entities_delete': 26,
    # Note: basegroup id 27 is absent (gap in autoincrement sequence).
    'translations_edit':                   28,
    'translations_delete':                 29,
    'grant_create':                        30,
    'grant_approve':                       31,
    'organization_approve':                32,
    'dictionary_status_edit':              33,
    'perspective_status_edit':             34,
}

# Inverse map: basegroup_id → "<subject>_<action>"
ROLE_ID_TO_NAME = {v: k for k, v in ROLE_CATALOG.items()}


def role_name_from_basegroup(basegroup):
    """Canonical role_name string for a BaseGroup instance. Used by
    GraphQL resolvers emitting `roles_names` (Chunk 9.3)."""
    return f"{basegroup.subject}_{basegroup.action}"


def resolve_role_ids(roles_ids, roles_names):
    """Dual-format input resolver for Chunk 9.3 mutations.

    Accepts two forms: `roles_ids: [int]` (legacy) OR `roles_names: [str]`
    (canonical). `roles_names` wins if both supplied. Returns the
    canonical basegroup-id list used by the existing SQL path
    (edit_role etc.). Unknown names raise KeyError (clearer than silent
    skip — prevents partial grants on malformed input).

    Used by add_dictionary_roles, delete_dictionary_roles,
    add_perspective_roles, delete_perspective_roles in Chunk 9.3.
    """
    if roles_names:
        return [ROLE_CATALOG[n] for n in roles_names]
    return roles_ids or []


# ---------------------------------------------------------------------
# Keto-write helpers — log-don't-raise wrappers
# ---------------------------------------------------------------------


def _keto_write_tuples_safe(entries):
    """Wrap keto_client.write_tuples with log-don't-raise. Per plan.md
    Chunk 9: Keto unavailability must NOT break permission grants in the
    app. Shadow mode (Chunk 11) + reconciliation (Chunk 11) surface and
    clean up any drift."""
    try:
        keto_client.write_tuples(entries)
    except Exception as exc:
        log.warning(
            "[keto-write] write_tuples failed (%s): %s — entries=%r. "
            "SQL side succeeded; Chunk 11 shadow/reconcile will catch drift.",
            type(exc).__name__, exc, entries)


def _keto_delete_tuple_safe(namespace, obj, relation, user_id):
    """Wrap keto_client.delete_tuple with log-don't-raise. See
    _keto_write_tuples_safe docstring for rationale."""
    try:
        keto_client.delete_tuple(namespace, obj, relation, user_id)
    except Exception as exc:
        log.warning(
            "[keto-write] delete_tuple failed (%s): %s — "
            "namespace=%s obj=%s relation=%s user_id=%s. "
            "SQL side succeeded; Chunk 11 shadow/reconcile will catch drift.",
            type(exc).__name__, exc, namespace, obj, relation, user_id)


def _keto_tuples_for_bulk_entries(entries):
    """Translate (user_id, group_id) pairs into Keto tuple shapes.

    Pre-fetches groups + basegroups in bulk via a single JOIN query to
    avoid N+1. Used by grant_user_permissions_bulk's Keto mirror.
    """
    group_ids = [gid for (_, gid) in entries]
    if not group_ids:
        return []
    # Single query fetches Group + its BaseGroup parent for each group_id.
    rows = (
        DBSession.query(Group, BaseGroup)
        .join(BaseGroup, Group.base_group_id == BaseGroup.id)
        .filter(Group.id.in_(group_ids))
        .all()
    )
    by_group_id = {g.id: (g, bg) for g, bg in rows}
    tuples = []
    for user_id, group_id in entries:
        if group_id not in by_group_id:
            log.warning(
                "[keto-write] bulk entry user_id=%s group_id=%s: Group not found; skipping Keto mirror.",
                user_id, group_id)
            continue
        g, bg = by_group_id[group_id]
        if g.subject_override:
            obj = ALL
        elif g.subject_client_id is not None and g.subject_object_id is not None:
            obj = f"{g.subject_client_id}_{g.subject_object_id}"
        elif g.subject_object_id is not None:
            obj = str(g.subject_object_id)
        else:
            log.warning(
                "[keto-write] bulk entry: Group %s has no subject shape; skipping.",
                group_id)
            continue
        tuples.append((bg.subject, obj, bg.action, user_id))
    return tuples


# ---------------------------------------------------------------------
# Grant / revoke — Group-based permissions
# ---------------------------------------------------------------------


def _ensure_group_and_membership(
    user, basegroup, subject_id=None, subject_override=False
):
    """SQL-side dedup-safe membership ensure: looks up or creates the
    Group row for (basegroup, subject_id/override), then ensures the
    user is a member. Returns the Group row.

    Shared between grant_user_permission and grant_user_permission_dedup;
    extracted because the SQL side is identical, only the Keto-side
    handling differs between the two.
    """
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

    return group


def grant_user_permission(
    user, basegroup, subject_id=None, subject_override=False
):
    """Grant `user` the permission identified by `basegroup` on the
    resource identified by `subject_id` (or wildcard if
    `subject_override=True`).

    Behavior matches the legacy direct-ORM pattern:
        if user not in group.users: group.users.append(user)

    Group row is created on-demand if (basegroup, subject_id, override)
    doesn't already exist. SQL side is idempotent (no duplicate row if
    user already in group). **Keto side is NOT** — repeated calls write
    duplicate tuples per Chunk 6's "Keto inserts are not idempotent"
    finding. For runtime request flows (single grant per call) this is
    fine. For script-style loops where the same grant may be replayed,
    use `grant_user_permission_dedup` instead.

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
    group = _ensure_group_and_membership(
        user, basegroup, subject_id, subject_override)

    # --- Keto mirror (unconditional insert; not idempotent on Keto side) ---
    obj = ALL if subject_override else encode_object(subject_id)
    _keto_write_tuples_safe([
        (basegroup.subject, obj, basegroup.action, user.id)
    ])

    return group


def grant_user_permission_dedup(
    user, basegroup, subject_id=None, subject_override=False
):
    """Dedup-safe variant of `grant_user_permission` — checks Keto for an
    existing tuple before insert.

    Why: Keto inserts are NOT idempotent (each insert generates a fresh
    UUID `shard_id`, so the same logical tuple can be inserted as multiple
    rows — see Chunk 6 finding). Script-style loops that may grant the
    same (user, basegroup, subject_id) more than once would multiply
    Keto tuples. This helper guards with a `keto_client.check()` first.

    Use sites:
    - Script grant paths in `convert_five_tiers.py` and
      `dictionary_dialeqt_converter.py` (replaced the legacy
      `if user not in new_group.users: new_group.users.append(user)`
      pattern).
    - Anywhere else a dedup-safe grant is needed (over `grant_user_permission`'s
      single-shot flavor).

    Performance cost: one extra Keto `check` per call (~1-2ms localhost).
    Negligible for scripts; for hot runtime grant paths,
    `grant_user_permission` is preferred.
    """
    group = _ensure_group_and_membership(
        user, basegroup, subject_id, subject_override)

    # --- Keto mirror with dedup ---
    obj = ALL if subject_override else encode_object(subject_id)
    if not keto_client.check(basegroup.subject, obj, basegroup.action, user.id):
        _keto_write_tuples_safe([
            (basegroup.subject, obj, basegroup.action, user.id)
        ])

    return group


def grant_user_permissions_bulk(entries):
    """Bulk-insert variant for the one Chunk-6-surveyed raw-SQL caller in
    `views/v2/sync.py:276`.

    `entries`: iterable of (user_id, group_id) pairs matching the
    current raw-SQL insert's shape.

    Preserves bulk efficiency (single multi-row insert).
    """
    # --- SQL path (Chunk 8 body) ---

    entries = list(entries)
    rows = [{"user_id": uid, "group_id": gid} for (uid, gid) in entries]
    if rows:
        DBSession.execute(user_to_group_association.insert().values(rows))

    # --- Keto mirror ---
    keto_tuples = _keto_tuples_for_bulk_entries(entries)
    if keto_tuples:
        _keto_write_tuples_safe(keto_tuples)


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

    # --- Keto mirror ---
    obj = ALL if subject_override else encode_object(subject_id)
    _keto_delete_tuple_safe(basegroup.subject, obj, basegroup.action, user.id)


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

    # --- Keto mirror ---
    _keto_write_tuples_safe([
        ('organization', str(organization.id), 'members', user.id)
    ])


def remove_user_from_organization(user, organization):
    """Remove `user` from `organization.users`. No-op if not a member."""
    # --- SQL path (Chunk 8 body) ---

    if user in organization.users:
        organization.users.remove(user)

    # --- Keto mirror ---
    _keto_delete_tuple_safe(
        'organization', str(organization.id), 'members', user.id)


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
