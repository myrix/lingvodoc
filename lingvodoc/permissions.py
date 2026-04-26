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
  organization membership ops; SQL-only, no Keto mirror (decision
  2026-04-26: rationale.md "Org-membership: revert to SQL").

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
# Grant / revoke — Group-based permissions — dispatch/direct/keto/shadow
# ---------------------------------------------------------------------
#
# Chunk 11.5 architectural symmetry with acl.check_* family:
#
#   grant_dispatch          ─┬─ KETO_ENABLED → grant_keto
#                            ├─ SHADOW_MODE  → grant_shadow  (direct + keto)
#                            └─ default      → grant_direct  (SQL only)
#
#   grant_direct     : SQL group lookup/create + user membership append
#   grant_keto       : Keto tuple write; with dedup=True, check-before-insert
#   grant_shadow     : run both; no explicit comparison signal (reconcile
#                      covers that at batch granularity). Functionally
#                      equivalent to the pre-refactor dual-write behavior.
#
# Same shape for revoke, bulk, org membership (see sections below).
# Dedup is a parameter on the grant family (orthogonal to backend
# selection). Legacy function names kept as thin aliases — callsites
# unchanged.
#
# Post-Chunk-12 simplification: delete the *_direct backends (their
# tables are gone); dispatch reduces to keto / shadow; or remove
# dispatch entirely and call keto directly from aliases.


def grant_direct(user, basegroup, subject_id=None, subject_override=False):
    """SQL-side grant: look up or create the Group row for (basegroup,
    subject_id/override), then ensure user is a member. Returns the
    Group row.

    Backend for `grant_dispatch` when KETO_ENABLED=False and SHADOW_MODE=False.
    Idempotent (no duplicate SQL row if user already in group).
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


def grant_keto(user, basegroup, subject_id=None, subject_override=False, dedup=False):
    """Keto-side grant: write the relation tuple for (basegroup.subject,
    encoded_object, basegroup.action, user.id). Returns None (no SQL
    Group row involved).

    When `dedup=True`, check Keto first and skip insert if the tuple
    already exists — guards against Keto's non-idempotent inserts
    (see Chunk 6 finding) in script loops where the same grant may
    repeat. Adds one Keto check RPC (~1-2ms localhost) per call.

    Backend for `grant_dispatch` when KETO_ENABLED=True, and one of the
    two legs of `grant_shadow`.
    """
    obj = ALL if subject_override else encode_object(subject_id)
    if dedup and keto_client.check(basegroup.subject, obj, basegroup.action, user.id):
        return None
    _keto_write_tuples_safe([
        (basegroup.subject, obj, basegroup.action, user.id)
    ])
    return None


def grant_shadow(user, basegroup, subject_id=None, subject_override=False, dedup=False):
    """Run grant_direct then grant_keto. Functionally equivalent to the
    pre-Chunk-11.5 dual-write behavior.

    No explicit comparison signal — writes either succeed on both backends
    or `_keto_write_tuples_safe` logs a Keto-side failure; any resulting
    drift is detected by reconcile (Chunk 11) at batch granularity.
    Backend for `grant_dispatch` when SHADOW_MODE=True.

    Returns the Group row from the direct leg (for backwards-compat with
    the previous `grant_user_permission` return value).
    """
    group = grant_direct(user, basegroup, subject_id, subject_override)
    grant_keto(user, basegroup, subject_id, subject_override, dedup=dedup)
    return group


def grant_dispatch(user, basegroup, subject_id=None, subject_override=False, dedup=False):
    """Flag-controlled dispatcher matching acl.check_dispatch's shape.

    Routes to grant_keto / grant_shadow / grant_direct based on
    acl.KETO_ENABLED + acl.SHADOW_MODE ini flags. Precedence:
    KETO_ENABLED > SHADOW_MODE > default (direct).

    `dedup=True` is orthogonal to backend selection; applies only to
    the Keto leg (SQL is already idempotent).
    """
    from lingvodoc import acl
    if acl.KETO_ENABLED:
        return grant_keto(user, basegroup, subject_id, subject_override, dedup=dedup)
    if acl.SHADOW_MODE:
        return grant_shadow(user, basegroup, subject_id, subject_override, dedup=dedup)
    return grant_direct(user, basegroup, subject_id, subject_override)


# --- Bulk grant ---------------------------------------------------------


def grant_bulk_direct(entries):
    """SQL-side bulk grant: multi-row INSERT into user_to_group_association.

    `entries`: iterable of (user_id, group_id) pairs.
    """
    entries = list(entries)
    rows = [{"user_id": uid, "group_id": gid} for (uid, gid) in entries]
    if rows:
        DBSession.execute(user_to_group_association.insert().values(rows))


def grant_bulk_keto(entries):
    """Keto-side bulk grant: translate (user_id, group_id) entries into
    Keto tuple shapes via `_keto_tuples_for_bulk_entries`, write in a
    single Keto RPC.

    Note: translation requires a live Group/BaseGroup JOIN query to
    resolve each group_id to (namespace, action, encoded_object).
    Post-Chunk-12 (no Group table), the bulk-entry shape needs to
    change to pass the translated tuples directly.
    """
    entries = list(entries)
    keto_tuples = _keto_tuples_for_bulk_entries(entries)
    if keto_tuples:
        _keto_write_tuples_safe(keto_tuples)


def grant_bulk_shadow(entries):
    """Run grant_bulk_direct then grant_bulk_keto. No comparison signal
    (same shape reasoning as grant_shadow)."""
    entries = list(entries)
    grant_bulk_direct(entries)
    grant_bulk_keto(entries)


def grant_bulk_dispatch(entries):
    """Flag-controlled dispatcher for bulk grants."""
    from lingvodoc import acl
    if acl.KETO_ENABLED:
        return grant_bulk_keto(entries)
    if acl.SHADOW_MODE:
        return grant_bulk_shadow(entries)
    return grant_bulk_direct(entries)


# --- Revoke -------------------------------------------------------------


def revoke_direct(user, basegroup, subject_id=None, subject_override=False):
    """SQL-side revoke: look up the Group row and remove user from
    group.users. No-op if group or membership doesn't exist."""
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


def revoke_keto(user, basegroup, subject_id=None, subject_override=False):
    """Keto-side revoke: delete the matching relation tuple. No-op if
    the tuple doesn't exist (delete_tuple is idempotent on Keto side)."""
    obj = ALL if subject_override else encode_object(subject_id)
    _keto_delete_tuple_safe(basegroup.subject, obj, basegroup.action, user.id)


def revoke_shadow(user, basegroup, subject_id=None, subject_override=False):
    """Run revoke_direct then revoke_keto."""
    revoke_direct(user, basegroup, subject_id, subject_override)
    revoke_keto(user, basegroup, subject_id, subject_override)


def revoke_dispatch(user, basegroup, subject_id=None, subject_override=False):
    """Flag-controlled dispatcher for revokes."""
    from lingvodoc import acl
    if acl.KETO_ENABLED:
        return revoke_keto(user, basegroup, subject_id, subject_override)
    if acl.SHADOW_MODE:
        return revoke_shadow(user, basegroup, subject_id, subject_override)
    return revoke_direct(user, basegroup, subject_id, subject_override)


# ---------------------------------------------------------------------
# Org membership — SQL-only by decision 2026-04-26 (see rationale.md
# "Org-membership: revert to SQL — discussion 2026-04-26").
# user_to_organization_association stays in SQL like grant.owners; not
# mirrored to Keto. The original organization#members Keto relation
# (declared in Chunk 3 OPL design for future subject-set rules) was
# never wired to actual permission derivation, so the migration is
# inverted: org membership is treated as a SQL-resident "is member of"
# flag, not a Keto principal-container relation.
# ---------------------------------------------------------------------


def add_user_to_organization(user, organization):
    """Add user to organization.users (SQL M2M append, idempotent).

    No Keto write — see decision 2026-04-26 in rationale.md. Org
    membership is SQL-only, parallel to grant.additional_metadata['owners'].
    """
    if user not in organization.users:
        organization.users.append(user)


def remove_user_from_organization(user, organization):
    """Remove user from organization.users (SQL M2M remove, idempotent).

    No Keto delete — see add_user_to_organization above.
    """
    if user in organization.users:
        organization.users.remove(user)


# ---------------------------------------------------------------------
# Backwards-compat aliases — legacy names delegate to dispatch.
# Callsites use these; they continue to work unchanged. Remove in
# Chunk 12 cleanup if desired (cosmetic — no functional reason to keep
# them as aliases post-cutover).
# ---------------------------------------------------------------------


def grant_user_permission(
    user, basegroup, subject_id=None, subject_override=False
):
    """Alias: delegates to grant_dispatch(dedup=False).

    Historical note: this was the canonical dual-write helper for
    Chunks 8+9. Kept as an alias for the ~44 existing callsites to
    avoid churn in the Chunk 11.5 refactor. Same semantics as before
    when KETO_ENABLED=False and SHADOW_MODE=False (the pre-11.5
    default). When flags flip, dispatch routing changes without
    callsite edits.
    """
    return grant_dispatch(user, basegroup, subject_id, subject_override, dedup=False)


def grant_user_permission_dedup(
    user, basegroup, subject_id=None, subject_override=False
):
    """Alias: delegates to grant_dispatch(dedup=True)."""
    return grant_dispatch(user, basegroup, subject_id, subject_override, dedup=True)


def grant_user_permissions_bulk(entries):
    """Alias: delegates to grant_bulk_dispatch."""
    return grant_bulk_dispatch(entries)


def revoke_user_permission(
    user, basegroup, subject_id=None, subject_override=False
):
    """Alias: delegates to revoke_dispatch."""
    return revoke_dispatch(user, basegroup, subject_id, subject_override)


# add_user_to_organization / remove_user_from_organization are defined
# directly above (lines ~456-485) as SQL-only operations. No dispatch
# quartet — see decision 2026-04-26 in rationale.md.


# ---------------------------------------------------------------------
# Enumeration-read dispatch — Chunk 11.5
# Parallel to acl.check_* dispatch pattern, for "list permissions on X"
# queries. Pre-11.5 these were Keto-only (Phase 4a migrated callers
# directly to keto_client.list_*); adding _direct + dispatch/shadow
# makes enumeration reads cutover-flippable + parity-checkable.
#
# Post-Chunk-12: _direct backends delete (SQL tables gone); dispatch
# reduces to keto. Callers keep using list_*_dispatch; internal routing
# simplifies.
# ---------------------------------------------------------------------


def list_permissions_on_object_direct(namespace, obj):
    """ORM-based enumeration: return {user_id: [action, ...]} for all
    grants on (namespace, obj).

    `obj` is the encoded object string:
    - `'__all__'` for wildcard (subject_override=True grants in the namespace);
    - `'<cid>_<oid>'` for compound-ID namespaces;
    - `'<oid>'` for single-int namespaces (organization).

    Walks BaseGroup × Group × user_to_group_association. Matches
    `keto_verify/object_list_parity.py:list_direct` shape.
    """
    query = (
        DBSession.query(user_to_group_association.c.user_id, BaseGroup.action)
        .join(Group, user_to_group_association.c.group_id == Group.id)
        .join(BaseGroup, Group.base_group_id == BaseGroup.id)
        .filter(BaseGroup.subject == namespace)
    )
    if obj == ALL:
        query = query.filter(Group.subject_override == True)
    elif '_' in str(obj):
        cid_str, oid_str = str(obj).split('_', 1)
        cid, oid = int(cid_str), int(oid_str)
        query = query.filter(
            Group.subject_override == False,
            Group.subject_client_id == cid,
            Group.subject_object_id == oid,
        )
    else:
        oid = int(obj)
        query = query.filter(
            Group.subject_override == False,
            Group.subject_client_id.is_(None),
            Group.subject_object_id == oid,
        )

    result = {}
    for user_id, action in query.all():
        result.setdefault(user_id, []).append(action)
    return result


def list_permissions_on_object_keto(namespace, obj):
    """Keto-side enumeration: delegate to keto_client.list_permissions_on_object."""
    return keto_client.list_permissions_on_object(namespace, obj)


def list_permissions_on_object_shadow(namespace, obj):
    """Run both backends, compare results, log divergence. Returns the
    direct-side answer (consistent with check_shadow's "direct wins"
    convention during the dual-run era).

    Unlike grant_shadow (which has no meaningful comparison signal),
    enumeration shadow IS useful — it runs one SQL query + one Keto RPC
    and compares the resulting {user_id: [actions]} maps, surfacing
    per-object drift at read time.
    """
    direct = list_permissions_on_object_direct(namespace, obj)
    try:
        keto = list_permissions_on_object_keto(namespace, obj)
    except Exception as exc:
        log.warning(
            "[keto-list-shadow] list_permissions_on_object_keto raised %s: "
            "namespace=%s obj=%r — using direct answer (%d users)",
            type(exc).__name__, namespace, obj, len(direct))
        return direct

    # Normalize for comparison: sort action lists.
    d_norm = {uid: sorted(actions) for uid, actions in direct.items()}
    k_norm = {uid: sorted(actions) for uid, actions in keto.items()}
    if d_norm != k_norm:
        log.warning(
            "[keto-list-shadow] mismatch on namespace=%s obj=%r: "
            "direct=%r keto=%r",
            namespace, obj, d_norm, k_norm)
    return direct


def list_permissions_on_object_dispatch(namespace, obj):
    """Flag-controlled dispatcher for per-object enumeration."""
    from lingvodoc import acl
    if acl.KETO_ENABLED:
        return list_permissions_on_object_keto(namespace, obj)
    if acl.SHADOW_MODE:
        return list_permissions_on_object_shadow(namespace, obj)
    return list_permissions_on_object_direct(namespace, obj)


def list_permissions_of_user_direct(user_id):
    """ORM-based enumeration: return {namespace: {object: [action, ...]}}
    for all grants held by user_id (BaseGroup-derived only).

    Per decision 2026-04-26 (rationale.md "Org-membership: revert to
    SQL"), `user_to_organization_association` membership is NOT included
    here — org membership lives SQL-only and isn't represented in the
    Keto enumeration either, so excluding it from _direct preserves
    dispatch parity with _keto. Sites that need org membership use
    `organization.users` (SQL ORM) directly; this function returns only
    the BaseGroup-derived permission grants that have a Keto mirror.
    """
    from collections import defaultdict

    result = defaultdict(lambda: defaultdict(set))

    # user_to_group_association grants (BaseGroup-derived)
    rows = (
        DBSession.query(
            BaseGroup.subject, BaseGroup.action,
            Group.subject_client_id, Group.subject_object_id, Group.subject_override)
        .join(Group, Group.base_group_id == BaseGroup.id)
        .join(user_to_group_association,
              user_to_group_association.c.group_id == Group.id)
        .filter(user_to_group_association.c.user_id == user_id)
        .all())
    for subj, action, cid, oid, override in rows:
        if override:
            obj = ALL
        elif cid is not None and oid is not None:
            obj = f"{cid}_{oid}"
        elif oid is not None:
            obj = str(oid)
        else:
            continue
        result[subj][obj].add(action)

    return {
        ns: {obj: sorted(actions) for obj, actions in objs.items()}
        for ns, objs in result.items()
    }


def list_permissions_of_user_keto(user_id):
    """Keto-side enumeration: delegate to keto_client.list_permissions_of_user."""
    return keto_client.list_permissions_of_user(user_id)


def list_permissions_of_user_shadow(user_id):
    """Run both, compare {namespace: {obj: [action]}} maps, log divergence.
    Returns the direct-side answer."""
    direct = list_permissions_of_user_direct(user_id)
    try:
        keto = list_permissions_of_user_keto(user_id)
    except Exception as exc:
        log.warning(
            "[keto-list-shadow] list_permissions_of_user_keto raised %s: "
            "user_id=%s — using direct answer (%d namespaces)",
            type(exc).__name__, user_id, len(direct))
        return direct

    d_norm = {
        ns: {obj: sorted(actions) for obj, actions in objs.items()}
        for ns, objs in direct.items()
    }
    k_norm = {
        ns: {obj: sorted(actions) for obj, actions in objs.items()}
        for ns, objs in keto.items()
    }
    if d_norm != k_norm:
        log.warning(
            "[keto-list-shadow] mismatch on user_id=%s: "
            "direct=%r keto=%r",
            user_id, d_norm, k_norm)
    return direct


def list_permissions_of_user_dispatch(user_id):
    """Flag-controlled dispatcher for per-user enumeration."""
    from lingvodoc import acl
    if acl.KETO_ENABLED:
        return list_permissions_of_user_keto(user_id)
    if acl.SHADOW_MODE:
        return list_permissions_of_user_shadow(user_id)
    return list_permissions_of_user_direct(user_id)


# ---------------------------------------------------------------------
# Default-permissions-on-create helper — Chunk 11.5
# Encapsulates the "grant default perspective/dictionary/etc roles on
# object create" pattern that was previously scattered across
# create_dbperspective, create_dbdictionary, create_dblanguage,
# create_gists_with_atoms, gql_organization.mutate, etc.
# ---------------------------------------------------------------------


def move_users_between_subjects(src_subject_id, dst_subject_id, defaults):
    """For each (ns, action) in `defaults`: enumerate users holding that
    permission on src_subject_id (via Keto), then revoke_dispatch from src
    and grant_dispatch on dst for each user.

    Used by merge flows (views/v2/merge.py dictionary_merge + perspective_merge)
    to transfer default-role grants from a source dictionary/perspective
    onto a destination when they're being merged.

    Args:
        src_subject_id: (cid, oid) tuple for the source object.
        dst_subject_id: (cid, oid) tuple for the destination object.
        defaults: iterable of (namespace, action) pairs to iterate (typically
            DICTIONARY_DEFAULTS or PERSPECTIVE_DEFAULTS).

    Uses dedup=True on the destination grant to prevent duplicate Keto
    tuples if a user already has the grant on dst. Per-user: one revoke
    + one grant; no Group table touched from callsite (only inside the
    dispatch backends, which Chunk 12 deletes).
    """
    src_obj = encode_object(src_subject_id)
    for namespace, action in defaults:
        basegroup = (
            DBSession.query(BaseGroup)
            .filter_by(subject=namespace, action=action)
            .first())
        if basegroup is None:
            log.warning(
                "[permissions] move_users_between_subjects: no BaseGroup for "
                "(%s, %s); skipping", namespace, action)
            continue

        user_relations = list_permissions_on_object_dispatch(namespace, src_obj)
        user_ids = [uid for uid, rels in user_relations.items() if action in rels]
        if not user_ids:
            continue
        users = DBSession.query(User).filter(User.id.in_(user_ids)).all()
        for user in users:
            revoke_dispatch(user, basegroup, subject_id=src_subject_id)
            grant_dispatch(user, basegroup, subject_id=dst_subject_id, dedup=True)


def grant_default_permissions(users, subject_id, defaults, subject_override=False):
    """Grant each (namespace, action) in `defaults` to each user in
    `users` for the given `subject_id`. Routes per-call through
    grant_dispatch with dedup=True.

    Args:
        users: iterable of User instances (deduped by caller if needed).
        subject_id: tuple (cid, oid) or int for single-int, or None for
            wildcard (subject_override=True mode).
        defaults: iterable of (namespace, action) tuples. Each pair must
            correspond to a BaseGroup row; looked up via (subject, action).
        subject_override: True for wildcard grants (the Keto tuple object
            becomes '__all__' instead of a specific encoded object). Used
            for the user-signup wildcard grants (NEW_USER_WILDCARDS);
            per-object creations pass subject_override=False (default).

    For each (user, namespace, action) triple, looks up the BaseGroup
    by (subject=namespace, action=action) and calls grant_dispatch with
    dedup=True. Missing BaseGroups are logged + skipped (shouldn't
    happen in seeded DBs).

    Dedup rationale: in creation paths, the same (user, namespace, action,
    subject_id) can legitimately be hit multiple times across namespaces
    (e.g., a user is both creator AND owner AND in attached_users → 3
    attempts for each default). Dedup keeps Keto tuples from multiplying.
    """
    # Batch the BaseGroup lookups — one query per (namespace, action) pair
    # rather than N × M. In practice defaults has ~10 entries and users has
    # ~2-5, so the overhead is small either way; batching is cleaner.
    basegroups_by_pair = {}
    for namespace, action in defaults:
        bg = (
            DBSession.query(BaseGroup)
            .filter_by(subject=namespace, action=action)
            .first()
        )
        if bg is None:
            log.warning(
                "[permissions] grant_default_permissions: no BaseGroup for "
                "(%s, %s); skipping for subject_id=%r",
                namespace, action, subject_id)
            continue
        basegroups_by_pair[(namespace, action)] = bg

    for user in users:
        for (namespace, action), bg in basegroups_by_pair.items():
            grant_dispatch(
                user, bg,
                subject_id=subject_id,
                subject_override=subject_override,
                dedup=True,
            )


# ---------------------------------------------------------------------
# Declarative defaults — which (namespace, action) pairs are auto-granted
# to creators + attached users of each resource type.
#
# Sources (derived from the current lingvodoc_template state, matches
# `SELECT subject, action FROM basegroup WHERE <flag>=true`):
# - PERSPECTIVE_DEFAULTS: BaseGroup.perspective_default = True
# - DICTIONARY_DEFAULTS:  BaseGroup.dictionary_default  = True
#
# Hard-coded rather than DB-queried to remove the BaseGroup lookup
# from the hot path + make the Chunk 12 drop surgical (no more
# BaseGroup table → no more .filter_by(perspective_default=True)).
# Regenerate with:
#     psql -d lingvodoc -tAc "
#       SELECT subject || ',' || action FROM basegroup
#       WHERE perspective_default = true
#       ORDER BY subject, action;"
# ---------------------------------------------------------------------

PERSPECTIVE_DEFAULTS = (
    ('approve_entities', 'create'),
    ('approve_entities', 'delete'),
    ('approve_entities', 'view'),
    ('lexical_entries_and_entities', 'create'),
    ('lexical_entries_and_entities', 'delete'),
    ('lexical_entries_and_entities', 'view'),
    ('perspective', 'delete'),
    ('perspective', 'edit'),
    ('perspective_role', 'create'),
    ('perspective_role', 'delete'),
    ('perspective_role', 'view'),
    ('perspective_status', 'edit'),
)

DICTIONARY_DEFAULTS = (
    ('dictionary', 'delete'),
    ('dictionary', 'edit'),
    ('dictionary_role', 'create'),
    ('dictionary_role', 'delete'),
    ('dictionary_role', 'view'),
    ('dictionary_status', 'edit'),
    ('merge', 'create'),
    ('perspective', 'create'),
)

# create_dblanguage: grants editor/deleter on the new language to creator.
# Derived from the `filter_by(name="Can edit/delete languages")` lookups
# previously hard-coded in `utils/creation.py:create_dblanguage`.
LANGUAGE_DEFAULTS = (
    ('language', 'edit'),
    ('language', 'delete'),
)

# create_gists_with_atoms / gql_translationatom.mutate: on a new
# translationatom, grant editor to creator. Derived from the
# `filter_by(name="Can edit translationatom")` lookup.
TRANSLATION_ATOM_DEFAULTS = (
    ('translations', 'edit'),
)

# gql_translationgist.mutate: on a new translationgist, grant deleter to creator.
# Derived from the `filter_by(name="Can delete translationgist")` lookup.
TRANSLATION_GIST_DEFAULTS = (
    ('translations', 'delete'),
)

# gql_organization.mutate: on a new organization, grant editor to creator.
# Derived from the `filter_by(name='Can edit organization')` lookup.
ORGANIZATION_DEFAULTS = (
    ('organization', 'edit'),
)

# user_and_login.new_user: on signup, grant wildcard (subject_override=True)
# create-permissions to the new user. These are NOT per-object grants — the
# subject_id is None and subject_override=True, producing Keto tuples of the
# shape `<namespace>:__all__#create@User:<id>`. Derived from the three
# filter_by(name=...) lookups ("Can create dictionaries" / "Can create
# languages" / "Can create translation strings").
NEW_USER_WILDCARDS = (
    ('dictionary', 'create'),
    ('language', 'create'),
    ('translation_string', 'create'),
)


# (namespace, action) → human-readable BaseGroup.name. Needed by the REST
# view_dictionary_roles response (views/v2/dictionary.py) which keys its
# roles_users / roles_organizations dicts by the BaseGroup.name. Chunk 11.5
# replaces the DB-query lookup with this constant; the wire format stays
# identical. Regenerate with:
#     psql -d lingvodoc -tAc "SELECT subject, action, name FROM basegroup
#                             ORDER BY subject, action;" | <format>
BASEGROUP_NAMES = {
    ('approve_entities', 'create'): 'Can approve lexical entries and publish',
    ('approve_entities', 'delete'): 'Can deactivate lexical entries',
    ('approve_entities', 'view'): 'Can view published lexical entries',
    ('dictionary', 'create'): 'Can create dictionaries',
    ('dictionary', 'delete'): 'Can delete dictionary',
    ('dictionary', 'edit'): 'Can edit dictionary options',
    ('dictionary_role', 'create'): 'Can create dictionary roles and assign collaborators',
    ('dictionary_role', 'delete'): 'Can resign users from dictionary editors',
    ('dictionary_role', 'view'): 'Can get dictionary role list',
    ('dictionary_status', 'edit'): 'Can edit dictionary status',
    ('edit_user', 'edit'): 'Can edit user',
    ('grant', 'approve'): 'Can approve grants',
    ('grant', 'create'): 'Can create grants',
    ('language', 'create'): 'Can create languages',
    ('language', 'delete'): 'Can delete languages',
    ('language', 'edit'): 'Can edit languages',
    ('lexical_entries_and_entities', 'create'): 'Can create lexical entries',
    ('lexical_entries_and_entities', 'delete'): 'Can delete lexical entries and entities',
    ('lexical_entries_and_entities', 'view'): 'Can view unpublished lexical entries',
    ('merge', 'create'): 'Can merge dictionaries and perspectives',
    ('organization', 'approve'): 'Can approve organizations',
    ('organization', 'create'): 'Can create organizations',
    ('organization', 'edit'): 'Can edit organization',
    ('perspective', 'create'): 'Can create perspectives',
    ('perspective', 'delete'): 'Can delete perspective',
    ('perspective', 'edit'): 'Can edit perspective',
    ('perspective_role', 'create'): 'Can create perspective roles and assign collaborators',
    ('perspective_role', 'delete'): 'Can resign users from perspective editors',
    ('perspective_role', 'view'): 'Can get perspective role list',
    ('perspective_status', 'edit'): 'Can edit perspective status',
    ('translations', 'delete'): 'Can delete translationgist',
    ('translations', 'edit'): 'Can edit translationatom',
    ('translation_string', 'create'): 'Can create translation strings',
}

# Inverse map: BaseGroup.name → (subject, action). Used by Chunk 11.8
# refactor of REST role-mgmt POST handlers + AddUserToBasegroup
# mutation; they receive the human-readable role_name from FE/test
# clients and need to resolve it to (namespace, action) for dispatch.
BASEGROUP_NAMES_REVERSE = {v: k for k, v in BASEGROUP_NAMES.items()}

# Org-membership creation: when add_user_to_organization runs, the user
# also gets the per-basegroup default permissions for the 3
# organization-namespace basegroups (approve/create/edit). This list is
# the basis for grant_default_permissions(...) in
# views/v2/organization.py (Chunk 11.8 refactor of the per-basegroup
# Group iteration). 'members' is NOT in this list — org membership is
# SQL-only post-revert (rationale.md "Org-membership: revert to SQL");
# the SQL-side org.users.append is what `add_user_to_organization`
# does directly.
ORGANIZATION_MEMBERSHIP_DEFAULTS = (
    ('organization', 'approve'),
    ('organization', 'create'),
    ('organization', 'edit'),
)


def revoke_default_permissions(users, subject_id, defaults, subject_override=False):
    """Mirror of grant_default_permissions for the revoke side. Iterates
    each user × each (namespace, action) pair, calling revoke_dispatch.

    Used by views/v2/organization.py (Chunk 11.8 refactor) when
    removing a user from an org — the membership-write goes through
    remove_user_from_organization, but the per-basegroup permissions
    must be revoked separately.
    """
    basegroups_by_pair = {}
    for namespace, action in defaults:
        bg = (
            DBSession.query(BaseGroup)
            .filter_by(subject=namespace, action=action)
            .first()
        )
        if bg is None:
            log.warning(
                "[permissions] revoke_default_permissions: no BaseGroup for "
                "(%s, %s); skipping for subject_id=%r",
                namespace, action, subject_id)
            continue
        basegroups_by_pair[(namespace, action)] = bg

    for user in users:
        for (namespace, action), bg in basegroups_by_pair.items():
            revoke_dispatch(
                user, bg,
                subject_id=subject_id,
                subject_override=subject_override,
            )


def grant_user_permission_wildcard(user_id, subject, action):
    """Grant `user_id` the wildcard permission for (subject, action).

    Used by the Chunk-8 thin-wrapper conversion of `AddUserToBasegroup`
    GraphQL mutation. Looks up the basegroup by (subject, action) and
    delegates to grant_dispatch(..., subject_override=True).

    Raises NoResultFound if no basegroup matches.
    """
    user = DBSession.query(User).filter_by(id=user_id).one()
    basegroup = (
        DBSession.query(BaseGroup)
        .filter_by(subject=subject, action=action)
        .one()
    )
    grant_dispatch(user, basegroup, subject_override=True)


# Chunk 11.8 — by-(subject, action)-pair grant/revoke helpers. Callers
# that have a (namespace, action) pair (rather than a BaseGroup instance)
# use these instead of looking up the BaseGroup themselves. Today the
# BaseGroup lookup happens INSIDE these helpers; Chunk 12 will simplify
# them to call _keto directly with (subject, action) since the BaseGroup
# table is gone.

def grant_user_permission_by_pair(user, namespace, action, subject_id=None,
                                  subject_override=False, dedup=False):
    """Grant (user, namespace, action) on subject_id (or wildcard).
    Looks up BaseGroup internally; callers don't need to.
    """
    bg = (
        DBSession.query(BaseGroup)
        .filter_by(subject=namespace, action=action)
        .first()
    )
    if bg is None:
        log.warning(
            "[permissions] grant_user_permission_by_pair: no BaseGroup for "
            "(%s, %s); skipping for user_id=%s subject_id=%r",
            namespace, action, user.id, subject_id)
        return
    return grant_dispatch(user, bg, subject_id=subject_id,
                          subject_override=subject_override, dedup=dedup)


def revoke_user_permission_by_pair(user, namespace, action, subject_id=None,
                                   subject_override=False):
    """Revoke (user, namespace, action) on subject_id (or wildcard).
    Looks up BaseGroup internally; callers don't need to.
    """
    bg = (
        DBSession.query(BaseGroup)
        .filter_by(subject=namespace, action=action)
        .first()
    )
    if bg is None:
        log.warning(
            "[permissions] revoke_user_permission_by_pair: no BaseGroup for "
            "(%s, %s); skipping for user_id=%s subject_id=%r",
            namespace, action, user.id, subject_id)
        return
    return revoke_dispatch(user, bg, subject_id=subject_id,
                           subject_override=subject_override)


# ---------------------------------------------------------------------
# Role-tuple helpers — Chunk 11.7
#
# Grant.additional_metadata['role_tuples'] (added by Alembic A) stores
# role identifiers as [namespace, action, encoded_object] triples,
# replacing the Chunk-12-incompatible Group.id list in
# additional_metadata['roles']. These helpers translate between
# Group ORM instances (used in the Chunk 11.7-window dual-write
# `add_dict_to_grant` branch) and the role_tuple wire shape, and
# resolve role_tuples back to a grant_dispatch call (used in the
# `grant_permission` accept handler).
#
# Post-Chunk-12 the Group ORM is gone; `role_tuple_for_group` becomes
# unused and can be deleted; `grant_user_permission_from_role_tuple`
# can drop its BaseGroup lookup once basegroup-by-(subject, action)
# is replaced by a constant-table lookup (Chunk 11.8 work — see
# BASEGROUP_NAMES_REVERSE planned addition).
# ---------------------------------------------------------------------


def role_tuple_for_group(group):
    """Encode a Group ORM instance as the [namespace, action, encoded_obj]
    triple matching what Chunk 11.7 Alembic A writes into
    Grant.additional_metadata['role_tuples'].

    Returns None for malformed Group rows (defensive — in current data
    every Group has an encodable subject shape).
    """
    bg = group.parent
    if group.subject_override:
        encoded = ALL  # '__all__'
    elif (group.subject_client_id is not None
          and group.subject_object_id is not None):
        encoded = f"{group.subject_client_id}_{group.subject_object_id}"
    elif group.subject_object_id is not None:
        encoded = str(group.subject_object_id)
    else:
        return None
    return [bg.subject, bg.action, encoded]


def grant_user_permission_from_role_tuple(user, role_tuple):
    """Resolve a role_tuple `[namespace, action, encoded_obj]` and dispatch
    the grant. Used by Chunk 11.7 userrequest accept-handler refactor in
    `views/v2/userrequests.py` and `schema/gql_userrequest.py` for the
    `grant_permission` branch (replaces the legacy
    `DBSession.query(Group).filter_by(id=role).one()` + `add_user_to_group`
    pattern that broke at Chunk 12 alembic drop).

    Logs + skips role_tuples whose (namespace, action) don't resolve to a
    BaseGroup — shouldn't happen in current data; defensive against
    Alembic A leaving stale entries.
    """
    ns, action, encoded_obj = role_tuple
    basegroup = (
        DBSession.query(BaseGroup)
        .filter_by(subject=ns, action=action)
        .first())
    if basegroup is None:
        log.warning(
            "[permissions] grant_user_permission_from_role_tuple: no "
            "BaseGroup for (%s, %s); skipping role_tuple %r",
            ns, action, role_tuple)
        return

    if encoded_obj == ALL:
        grant_dispatch(user, basegroup, subject_override=True)
    elif '_' in encoded_obj:
        cid_str, oid_str = encoded_obj.split('_', 1)
        grant_dispatch(
            user, basegroup,
            subject_id=(int(cid_str), int(oid_str)))
    else:
        grant_dispatch(user, basegroup, subject_id=int(encoded_obj))


# ---------------------------------------------------------------------
# REST traversal-ACL helpers — Chunk 11.9
#
# Refactored from models.py:acl_by_groups / acl_by_groups_single_id /
# acl_by_subject_override into the standard direct/keto/shadow/dispatch
# quartet pattern. Used by the ACL-mixin __acl__ methods (ACLMixin,
# SimpleAclMixin, NoIdAclMixin) + the custom-__acl__ overrides in
# PerspectiveEntityAcl + LexicalViewAcl. Those mixins+overrides feed
# Pyramid's ACLAuthorizationPolicy.permits() for the ~50 REST routes
# with `permission='X'` decorators (audit 2026-04-25 confirmed live use).
#
# Key design — the _keto branch returns (Allow, Authenticated, action)
# tuples instead of group-specific principal strings. ACL match becomes
# "any authenticated user gets the actions Keto says they have on this
# resource". `Authenticated` is in Pyramid's default principal set.
# Effect: groupfinder's group-string output becomes mostly-unused under
# KETO_ENABLED=true. Chunk 12 then unwires + deletes groupfinder.
#
# Special-case: the Published-perspective `Everyone` view+preview path
# (preserves anonymous-read semantics) is preserved identically across
# direct + keto branches — added before any user-resolution.
#
# Org-membership-derived permissions are NOT enumerated by the _keto
# branch. Production has 0 rows in organization_to_group_association
# (re-verified 2026-04-25); Chunk 3 OPL design explicitly omitted
# org→permissions subject-set rules. Matches direct-branch behavior in
# current data. See rationale.md "Open Question 2 resolution" and the
# comment in acl_by_groups_keto below.
# ---------------------------------------------------------------------

from pyramid.security import Allow, Authenticated, Everyone, ALL_PERMISSIONS
from lingvodoc.models import Client, DictionaryPerspective


def _check_org_membership_assumption_holds():
    """Sanity probe: assert organization_to_group_association is still
    empty in current DB. If it ever rises above zero, the Chunk 11.9
    refactor's omission of org-derived permissions becomes a
    correctness bug. Logs a warning rather than asserting — the
    refactor would silently drop org perms, but per Chunk 3 OPL design
    that's acceptable as long as the table stays empty.

    Called once per acl_by_groups_keto invocation? Too costly. Defer
    to a periodic monitoring probe (out of scope for this module).
    Mention here for the comment-pointer."""
    pass  # see rationale.md "Open Question 2 resolution"


def acl_by_groups_direct(object_id, client_id, subject, request):
    """Current SQL-walk behavior. Body identical to legacy
    `models.py:acl_by_groups` (lines 2389-2411). `request` parameter
    accepted but unused by direct branch — kept for signature symmetry
    with _keto."""
    acls = []  # DANGER if acls do not work -- uncomment string below
    # acls += [(Allow, Everyone, ALL_PERMISSIONS)]
    groups = DBSession.query(Group).filter_by(subject_override=True).join(BaseGroup).filter_by(subject=subject).all()
    if client_id and object_id:
        if subject in ['approve_entities']:
            persp = DBSession.query(DictionaryPerspective).filter_by(client_id=client_id, object_id=object_id).first()
            if persp:
                if persp.state == 'Published' or persp.state == 'Limited access':
                    acls += [(Allow, Everyone, 'view'), (Allow, Everyone, 'preview')]
    groups += DBSession.query(Group).filter_by(subject_client_id=client_id, subject_object_id=object_id). \
        join(BaseGroup).filter_by(subject=subject).all()
    for group in groups:
        base_group = group.parent
        if group.subject_override:
            group_name = base_group.action + ":" + base_group.subject + ":" + str(group.subject_override)
        else:
            group_name = base_group.action + ":" + base_group.subject \
                         + ":" + str(group.subject_client_id) + ":" + str(group.subject_object_id)
        acls += [(Allow, group_name, base_group.action)]
    return acls


def acl_by_groups_keto(object_id, client_id, subject, request):
    """Keto-derived ACL. Returns (Allow, Authenticated, action) tuples
    for each action the requesting user has on (subject, encoded_object).
    Plus per-resource Everyone-view fast-path for Published perspectives
    (matches direct-branch semantics for anonymous read).

    NOTE: Org-derived permissions are NOT enumerated here. Production
    has 0 rows in organization_to_group_association (re-verified
    2026-04-25); Chunk 3 OPL design explicitly omitted org→permissions
    subject-set rules. If/when org→permissions becomes a real feature,
    this function needs extension AND namespaces.ts needs a `members`
    subject-set rule. See rationale.md "Open Question 2 resolution" +
    Chunk 3 design.
    """
    acls = []

    # Special-case: Published / Limited-access perspective gets Everyone
    # view+preview for approve_entities subject (preserves anonymous-read
    # semantics — must run before any user-resolution to handle anon).
    if subject == 'approve_entities' and client_id and object_id:
        persp = DBSession.query(DictionaryPerspective).filter_by(
            client_id=client_id, object_id=object_id).first()
        if persp and persp.state in ('Published', 'Limited access'):
            acls += [(Allow, Everyone, 'view'), (Allow, Everyone, 'preview')]

    # Resolve user from request; anonymous → return only Everyone-acls (if any)
    if request is None:
        return acls
    userid = request.authenticated_userid
    if not userid:
        return acls
    client = DBSession.query(Client).filter_by(id=userid).first()
    if not client:
        return acls
    user_id = client.user_id

    # Per-object grants from Keto
    obj_str = encode_object((client_id, object_id) if client_id else object_id)
    user_perms = keto_client.list_permissions_of_user(user_id)
    namespace_perms = user_perms.get(subject, {})
    for action in namespace_perms.get(obj_str, []):
        acls.append((Allow, Authenticated, action))
    # Wildcard (subject_override) grants
    for action in namespace_perms.get(ALL, []):
        acls.append((Allow, Authenticated, action))

    return acls


def acl_by_groups_shadow(object_id, client_id, subject, request):
    """Run both, compare DECISION outcomes (not raw ACL list shapes —
    they differ by design between direct and keto branches). Returns
    the direct-branch ACL (Pyramid uses it). Logs decision mismatches
    with full context."""
    direct = acl_by_groups_direct(object_id, client_id, subject, request)
    try:
        keto = acl_by_groups_keto(object_id, client_id, subject, request)
    except Exception as exc:
        log.warning(
            "[keto-acl-shadow] keto branch raised %s on (%s, client_id=%s, "
            "object_id=%s): %s — using direct",
            type(exc).__name__, subject, client_id, object_id, exc)
        return direct
    _compare_acl_decisions(direct, keto, request, subject, object_id, client_id)
    return direct


def acl_by_groups_dispatch(object_id, client_id, subject, request):
    """Flag-controlled dispatcher matching the standard pattern."""
    from lingvodoc import acl as _acl
    if _acl.KETO_ENABLED:
        return acl_by_groups_keto(object_id, client_id, subject, request)
    if _acl.SHADOW_MODE:
        return acl_by_groups_shadow(object_id, client_id, subject, request)
    return acl_by_groups_direct(object_id, client_id, subject, request)


# --- single-int variant (organization namespace) --------------------


def acl_by_groups_single_id_direct(object_id, subject, request):
    """Body identical to legacy `models.py:acl_by_groups_single_id`."""
    acls = []
    groups = DBSession.query(Group).filter_by(subject_override=True).join(BaseGroup).filter_by(subject=subject).all()
    groups += DBSession.query(Group).filter_by(subject_client_id=None, subject_object_id=object_id). \
        join(BaseGroup).filter_by(subject=subject).all()
    for group in groups:
        base_group = group.parent
        if group.subject_override:
            group_name = base_group.action + ":" + base_group.subject + ":" + str(group.subject_override)
        else:
            group_name = base_group.action + ":" + base_group.subject \
                         + ":" + str(group.subject_object_id)
        acls += [(Allow, group_name, base_group.action)]
    return acls


def acl_by_groups_single_id_keto(object_id, subject, request):
    """Keto-derived single-int ACL (organization namespace)."""
    acls = []
    if request is None:
        return acls
    userid = request.authenticated_userid
    if not userid:
        return acls
    client = DBSession.query(Client).filter_by(id=userid).first()
    if not client:
        return acls
    user_id = client.user_id

    obj_str = encode_object(object_id) if object_id is not None else None
    user_perms = keto_client.list_permissions_of_user(user_id)
    namespace_perms = user_perms.get(subject, {})
    if obj_str is not None:
        for action in namespace_perms.get(obj_str, []):
            acls.append((Allow, Authenticated, action))
    for action in namespace_perms.get(ALL, []):
        acls.append((Allow, Authenticated, action))
    return acls


def acl_by_groups_single_id_shadow(object_id, subject, request):
    direct = acl_by_groups_single_id_direct(object_id, subject, request)
    try:
        keto = acl_by_groups_single_id_keto(object_id, subject, request)
    except Exception as exc:
        log.warning(
            "[keto-acl-shadow] keto branch raised %s on (single_id %s, "
            "object_id=%s): %s — using direct",
            type(exc).__name__, subject, object_id, exc)
        return direct
    _compare_acl_decisions(direct, keto, request, subject, object_id, None)
    return direct


def acl_by_groups_single_id_dispatch(object_id, subject, request):
    from lingvodoc import acl as _acl
    if _acl.KETO_ENABLED:
        return acl_by_groups_single_id_keto(object_id, subject, request)
    if _acl.SHADOW_MODE:
        return acl_by_groups_single_id_shadow(object_id, subject, request)
    return acl_by_groups_single_id_direct(object_id, subject, request)


# --- subject-override-only variant (grant namespace) ---------------


def acl_by_subject_override_direct(subject, request):
    """Body identical to legacy `models.py:acl_by_subject_override`."""
    acls = []
    groups = DBSession.query(Group).filter_by(subject_override=True).join(BaseGroup).filter_by(subject=subject).all()
    for group in groups:
        base_group = group.parent
        group_name = base_group.action + ":" + base_group.subject + ":" + str(group.subject_override)
        acls += [(Allow, group_name, base_group.action)]
    return acls


def acl_by_subject_override_keto(subject, request):
    """Keto-derived wildcard-only ACL."""
    acls = []
    if request is None:
        return acls
    userid = request.authenticated_userid
    if not userid:
        return acls
    client = DBSession.query(Client).filter_by(id=userid).first()
    if not client:
        return acls
    user_id = client.user_id

    user_perms = keto_client.list_permissions_of_user(user_id)
    namespace_perms = user_perms.get(subject, {})
    for action in namespace_perms.get(ALL, []):
        acls.append((Allow, Authenticated, action))
    return acls


def acl_by_subject_override_shadow(subject, request):
    direct = acl_by_subject_override_direct(subject, request)
    try:
        keto = acl_by_subject_override_keto(subject, request)
    except Exception as exc:
        log.warning(
            "[keto-acl-shadow] keto branch raised %s on (override %s): "
            "%s — using direct",
            type(exc).__name__, subject, exc)
        return direct
    _compare_acl_decisions(direct, keto, request, subject, None, None)
    return direct


def acl_by_subject_override_dispatch(subject, request):
    from lingvodoc import acl as _acl
    if _acl.KETO_ENABLED:
        return acl_by_subject_override_keto(subject, request)
    if _acl.SHADOW_MODE:
        return acl_by_subject_override_shadow(subject, request)
    return acl_by_subject_override_direct(subject, request)


# --- shadow-comparison helpers --------------------------------------


def _evaluate_acl(acls, principals, action):
    """Mirror of pyramid.authorization.ACLAuthorizationPolicy.permits's
    iteration logic. Returns True if `action` is permitted by `acls`
    given `principals` (Pyramid principal-string set), False otherwise.

    Handles ALL_PERMISSIONS (perm is iterable + action in perm) and
    plain-string perm matches. Stops at first match per the
    Allow-overrides-Deny semantics of ACLAuthorizationPolicy.
    """
    for ace in acls:
        # ACE shape: (Allow|Deny, principal, perm). perm may be a
        # string or ALL_PERMISSIONS (which has __iter__ + __contains__).
        action_or_deny, principal, perm = ace
        if principal in principals:
            # ALL_PERMISSIONS path: perm is iterable (it's a sentinel
            # object that behaves like "any action"). Check `action in
            # perm` per Pyramid's own check.
            if hasattr(perm, '__iter__') and not isinstance(perm, str):
                if action in perm:
                    return action_or_deny == Allow
            elif perm == action:
                return action_or_deny == Allow
    return False


def _compare_acl_decisions(direct_acls, keto_acls, request, subject, object_id, client_id):
    """For each action seen in either ACL, evaluate whether direct vs
    keto would permit. Log mismatches.

    Used in shadow mode. Comparison is decision-level not list-level
    because direct branch uses group-string principals
    (`"create:perspective:5_3"`) while keto branch uses `Authenticated`
    — the raw ACL lists differ by design.
    """
    actions = set()
    for ace in direct_acls + keto_acls:
        perm = ace[2]
        if hasattr(perm, '__iter__') and not isinstance(perm, str):
            # ALL_PERMISSIONS — skip in this comparison; both branches
            # produce the same Admin-only paths via static
            # AuthenticatedAcl/AdminAcl factories which don't reach here.
            continue
        actions.add(perm)
    if not actions:
        return

    # Cache request.effective_principals to avoid recomputing per action.
    # request is None only in scripts/non-Pyramid contexts (acl_by_*_keto
    # returns early in that case, so shadow comparison wouldn't run).
    if request is None:
        return
    principals = request.effective_principals
    for action in actions:
        d = _evaluate_acl(direct_acls, principals, action)
        k = _evaluate_acl(keto_acls, principals, action)
        if d != k:
            log.warning(
                "[keto-acl-shadow] mismatch on action=%s subject=%s "
                "obj=(client_id=%s, object_id=%s): direct_permits=%s "
                "keto_permits=%s",
                action, subject, client_id, object_id, d, k)
