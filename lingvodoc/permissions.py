"""Permission grant / revoke + traversal-ACL helpers.

Post-Chunk-12 (Keto migration final cleanup): the SQL permission backend
(BaseGroup / Group / user_to_group_association tables) is gone. Every
runtime grant / revoke / list / acl-derivation call routes to Keto
exclusively. This module is the consolidated entry point.

Sibling of `acl.py` (which handles permission CHECKS).

Dispatch shape preserved as thin aliases: callers continue to use
`grant_dispatch`, `acl_by_groups_dispatch`, `list_permissions_of_user_dispatch`
etc.; internally they all call the corresponding `_keto` function. The
`_direct` and `_shadow` variants from Chunk 11.5 / 11.9 are deleted —
they referenced SQL tables that no longer exist.

NOT in scope here:
- Permission CHECKS (acl.py — `check_keto`, `check_dispatch`)
- Keto OPL declaration (keto/namespaces.ts)
- Keto-side enumeration plumbing (keto_client)
"""

import logging

from lingvodoc import keto_client
from lingvodoc.keto_client import ALL, encode_object
from lingvodoc.models import (
    DBSession,
    Organization,
    User,
)

from pyramid.security import Allow, Authenticated, Everyone, ALL_PERMISSIONS

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------
# Role catalog (Chunk 9.3) — bidirectional map for legacy-compat roles_ids
# wire format. The basegroup IDs are now logical role IDs (no SQL row);
# the catalog lifts FE wire formats to (namespace, action) pairs.
# ---------------------------------------------------------------------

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

# Inverse map: id → "<subject>_<action>"
ROLE_ID_TO_NAME = {v: k for k, v in ROLE_CATALOG.items()}


def resolve_role_ids(roles_ids, roles_names):
    """Dual-format input resolver for Chunk 9.3 mutations.

    Accepts two forms: `roles_ids: [int]` (legacy) OR `roles_names: [str]`
    (canonical). `roles_names` wins if both supplied. Returns the
    canonical id list. Unknown names raise KeyError (clearer than silent
    skip — prevents partial grants on malformed input).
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
    app. Drift surfaces in monitoring; cleanup via reconcile_keto.py."""
    try:
        keto_client.write_tuples(entries)
    except Exception as exc:
        log.warning(
            "[keto-write] write_tuples failed (%s): %s — entries=%r.",
            type(exc).__name__, exc, entries)


def _keto_delete_tuple_safe(namespace, obj, relation, user_id):
    """Wrap keto_client.delete_tuple with log-don't-raise."""
    try:
        keto_client.delete_tuple(namespace, obj, relation, user_id)
    except Exception as exc:
        log.warning(
            "[keto-write] delete_tuple failed (%s): %s — "
            "namespace=%s obj=%s relation=%s user_id=%s.",
            type(exc).__name__, exc, namespace, obj, relation, user_id)


# ---------------------------------------------------------------------
# Grant / revoke — Keto-only (post-Chunk-12)
# ---------------------------------------------------------------------
#
# `_dispatch` aliases preserved for callsite compat. They route to
# `_keto` unconditionally — the `_direct` and `_shadow` variants from
# the Chunk 11.5 / 11.9 dispatch quartet are deleted (SQL tables gone).
#
# Bulk grant family (grant_bulk_*) was deleted in Chunk 12: the only
# caller was `views/v2/sync.py:basic_sync` which is now NIE'd
# (bucket-C). If a Keto-only bulk path is needed in future, call
# `_keto_write_tuples_safe(entries)` directly with translated tuples.
#
# The `grant_keto` API still takes a "basegroup-shaped" arg for
# back-compat with existing callsites, but post-Chunk-12 there is no
# BaseGroup ORM class. Callers either:
#   - Use the alias APIs (`grant_user_permission`, etc.) which take a
#     basegroup-shaped object and read .subject + .action attributes;
#   - Use the by-pair APIs (`grant_user_permission_by_pair`, etc.)
#     which take (namespace, action) directly;
#   - Use the role-tuple API (`grant_user_permission_from_role_tuple`)
#     for grant.additional_metadata['role_tuples'] resolution.
#
# A "basegroup-shaped object" post-Chunk-12 is any duck-typed object
# with `.subject` and `.action` attributes. Callers that previously
# passed a `BaseGroup` ORM instance now construct a small struct (e.g.
# `types.SimpleNamespace(subject=..., action=...)`) — but in practice
# all callers route through the by-pair or role-tuple APIs, so the
# duck-typing is rarely exercised.


def grant_keto(user, basegroup, subject_id=None, subject_override=False, dedup=False):
    """Keto-side grant: write the relation tuple for (basegroup.subject,
    encoded_object, basegroup.action, user.id).

    `basegroup` is duck-typed: any object with `.subject` and `.action`
    attributes. Pre-Chunk-12 this was a `BaseGroup` ORM instance; post
    it's a synthetic struct from the by-pair/role-tuple APIs.

    When `dedup=True`, check Keto first and skip insert if the tuple
    already exists — guards against Keto's non-idempotent inserts in
    script loops.
    """
    obj = ALL if subject_override else encode_object(subject_id)
    if dedup and keto_client.check(basegroup.subject, obj, basegroup.action, user.id):
        return None
    _keto_write_tuples_safe([
        (basegroup.subject, obj, basegroup.action, user.id)
    ])
    return None


def grant_dispatch(user, basegroup, subject_id=None, subject_override=False, dedup=False):
    """Thin alias for grant_keto. Post-Chunk-12: the only backend."""
    return grant_keto(user, basegroup, subject_id, subject_override, dedup=dedup)


def revoke_keto(user, basegroup, subject_id=None, subject_override=False):
    """Keto-side revoke: delete the matching relation tuple. No-op if
    the tuple doesn't exist (delete_tuple is idempotent on Keto side)."""
    obj = ALL if subject_override else encode_object(subject_id)
    _keto_delete_tuple_safe(basegroup.subject, obj, basegroup.action, user.id)


def revoke_dispatch(user, basegroup, subject_id=None, subject_override=False):
    """Thin alias for revoke_keto."""
    return revoke_keto(user, basegroup, subject_id, subject_override)


# ---------------------------------------------------------------------
# Org membership — SQL-only by decision 2026-04-26 (rationale.md
# "Org-membership: revert to SQL — discussion 2026-04-26").
# ---------------------------------------------------------------------


def add_user_to_organization(user, organization):
    """Add user to organization.users (SQL M2M append, idempotent).

    No Keto write — see decision 2026-04-26 in rationale.md. Org
    membership is SQL-only, parallel to grant.additional_metadata['owners'].
    """
    if user not in organization.users:
        organization.users.append(user)


def remove_user_from_organization(user, organization):
    """Remove user from organization.users (SQL M2M remove, idempotent)."""
    if user in organization.users:
        organization.users.remove(user)


# ---------------------------------------------------------------------
# Backwards-compat aliases — legacy names retained for the ~44 existing
# callsites in views/schema modules.
# ---------------------------------------------------------------------


def grant_user_permission(user, basegroup, subject_id=None, subject_override=False):
    """Alias: delegates to grant_dispatch(dedup=False)."""
    return grant_dispatch(user, basegroup, subject_id, subject_override, dedup=False)


def grant_user_permission_dedup(user, basegroup, subject_id=None, subject_override=False):
    """Alias: delegates to grant_dispatch(dedup=True)."""
    return grant_dispatch(user, basegroup, subject_id, subject_override, dedup=True)


def revoke_user_permission(user, basegroup, subject_id=None, subject_override=False):
    """Alias: delegates to revoke_dispatch."""
    return revoke_dispatch(user, basegroup, subject_id, subject_override)


# ---------------------------------------------------------------------
# Enumeration-read dispatch
# ---------------------------------------------------------------------


def list_permissions_on_object_keto(namespace, obj):
    """Keto-side enumeration: delegate to keto_client.list_permissions_on_object."""
    return keto_client.list_permissions_on_object(namespace, obj)


def list_permissions_on_object_dispatch(namespace, obj):
    """Thin alias for list_permissions_on_object_keto."""
    return list_permissions_on_object_keto(namespace, obj)


def list_permissions_of_user_keto(user_id):
    """Keto-side enumeration: delegate to keto_client.list_permissions_of_user."""
    return keto_client.list_permissions_of_user(user_id)


def list_permissions_of_user_dispatch(user_id):
    """Thin alias for list_permissions_of_user_keto."""
    return list_permissions_of_user_keto(user_id)


# ---------------------------------------------------------------------
# Default-permissions-on-create helper
# Encapsulates the "grant default perspective/dictionary/etc roles on
# object create" pattern. Post-Chunk-12: rewritten to skip BaseGroup
# lookup; constructs a synthetic basegroup-shape per (namespace, action)
# pair using a small struct.
# ---------------------------------------------------------------------


class _BasegroupShape:
    """Duck-type stand-in for the deleted BaseGroup ORM class. Used
    internally to feed grant_keto/revoke_keto's `.subject`/`.action`
    attribute reads. Has no DB row — purely a tuple-with-attribute-access."""

    __slots__ = ('subject', 'action')

    def __init__(self, subject, action):
        self.subject = subject
        self.action = action


def move_users_between_subjects(src_subject_id, dst_subject_id, defaults):
    """For each (ns, action) in `defaults`: enumerate users holding that
    permission on src_subject_id (via Keto), then revoke from src and
    grant on dst for each user.

    Used by merge flows (views/v2/merge.py) to transfer default-role
    grants from a source dictionary/perspective onto a destination when
    they're being merged.

    Args:
        src_subject_id: (cid, oid) tuple for the source object.
        dst_subject_id: (cid, oid) tuple for the destination object.
        defaults: iterable of (namespace, action) pairs (typically
            DICTIONARY_DEFAULTS or PERSPECTIVE_DEFAULTS).

    Uses dedup=True on the destination grant to prevent duplicate Keto
    tuples if a user already has the grant on dst.
    """
    src_obj = encode_object(src_subject_id)
    for namespace, action in defaults:
        bg = _BasegroupShape(namespace, action)
        user_relations = list_permissions_on_object_dispatch(namespace, src_obj)
        user_ids = [uid for uid, rels in user_relations.items() if action in rels]
        if not user_ids:
            continue
        users = DBSession.query(User).filter(User.id.in_(user_ids)).all()
        for user in users:
            revoke_dispatch(user, bg, subject_id=src_subject_id)
            grant_dispatch(user, bg, subject_id=dst_subject_id, dedup=True)


def grant_default_permissions(users, subject_id, defaults, subject_override=False):
    """Grant each (namespace, action) in `defaults` to each user in
    `users` for the given `subject_id`. Routes per-call through
    grant_dispatch with dedup=True.
    """
    basegroups_by_pair = {
        (ns, action): _BasegroupShape(ns, action)
        for (ns, action) in defaults
    }
    for user in users:
        for (ns, action), bg in basegroups_by_pair.items():
            grant_dispatch(
                user, bg,
                subject_id=subject_id,
                subject_override=subject_override,
                dedup=True,
            )


def revoke_default_permissions(users, subject_id, defaults, subject_override=False):
    """Mirror of grant_default_permissions for the revoke side."""
    basegroups_by_pair = {
        (ns, action): _BasegroupShape(ns, action)
        for (ns, action) in defaults
    }
    for user in users:
        for (ns, action), bg in basegroups_by_pair.items():
            revoke_dispatch(
                user, bg,
                subject_id=subject_id,
                subject_override=subject_override,
            )


# ---------------------------------------------------------------------
# Declarative defaults — which (namespace, action) pairs are auto-granted
# to creators + attached users of each resource type.
#
# Sources (derived from the lingvodoc_template state pre-Chunk-12,
# matched `SELECT subject, action FROM basegroup WHERE <flag>=true`):
# - PERSPECTIVE_DEFAULTS: BaseGroup.perspective_default = True
# - DICTIONARY_DEFAULTS:  BaseGroup.dictionary_default  = True
# Hard-coded permanently — basegroup table no longer exists.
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

LANGUAGE_DEFAULTS = (
    ('language', 'edit'),
    ('language', 'delete'),
)

TRANSLATION_ATOM_DEFAULTS = (
    ('translations', 'edit'),
)

TRANSLATION_GIST_DEFAULTS = (
    ('translations', 'delete'),
)

ORGANIZATION_DEFAULTS = (
    ('organization', 'edit'),
)

# user_and_login.new_user: on signup, grant wildcard create-permissions
# to the new user. Subject_override=True mode.
NEW_USER_WILDCARDS = (
    ('dictionary', 'create'),
    ('language', 'create'),
    ('translation_string', 'create'),
)


# (namespace, action) → human-readable role name. Used by REST
# view_dictionary_roles response which keys roles_users / roles_organizations
# dicts by the role name.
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

BASEGROUP_NAMES_REVERSE = {v: k for k, v in BASEGROUP_NAMES.items()}

ORGANIZATION_MEMBERSHIP_DEFAULTS = (
    ('organization', 'approve'),
    ('organization', 'create'),
    ('organization', 'edit'),
)


def grant_user_permission_wildcard(user_id, subject, action):
    """Grant `user_id` the wildcard permission for (subject, action).

    Used by `AddUserToBasegroup` GraphQL mutation.
    """
    user = DBSession.query(User).filter_by(id=user_id).one()
    bg = _BasegroupShape(subject, action)
    grant_dispatch(user, bg, subject_override=True)


# Chunk 11.8 — by-(namespace, action)-pair grant/revoke helpers.

def grant_user_permission_by_pair(user, namespace, action, subject_id=None,
                                  subject_override=False, dedup=False):
    """Grant (user, namespace, action) on subject_id (or wildcard)."""
    bg = _BasegroupShape(namespace, action)
    return grant_dispatch(user, bg, subject_id=subject_id,
                          subject_override=subject_override, dedup=dedup)


def revoke_user_permission_by_pair(user, namespace, action, subject_id=None,
                                   subject_override=False):
    """Revoke (user, namespace, action) on subject_id (or wildcard)."""
    bg = _BasegroupShape(namespace, action)
    return revoke_dispatch(user, bg, subject_id=subject_id,
                           subject_override=subject_override)


# ---------------------------------------------------------------------
# Role-tuple helper
#
# Grant.additional_metadata['role_tuples'] (added by Chunk 11.7 Alembic A)
# stores role identifiers as [namespace, action, encoded_object] triples.
# Used by the userrequest accept-handler refactor in
# `views/v2/userrequests.py` and `schema/gql_userrequest.py`.
# ---------------------------------------------------------------------


def grant_user_permission_from_role_tuple(user, role_tuple):
    """Resolve a role_tuple `[namespace, action, encoded_obj]` and
    dispatch the grant.
    """
    ns, action, encoded_obj = role_tuple
    bg = _BasegroupShape(ns, action)

    if encoded_obj == ALL:
        grant_dispatch(user, bg, subject_override=True)
    elif '_' in encoded_obj:
        cid_str, oid_str = encoded_obj.split('_', 1)
        grant_dispatch(
            user, bg,
            subject_id=(int(cid_str), int(oid_str)))
    else:
        grant_dispatch(user, bg, subject_id=int(encoded_obj))


# ---------------------------------------------------------------------
# REST traversal-ACL helpers — Chunk 11.9
#
# Used by the ACL-mixin __acl__ methods (ACLMixin, SimpleAclMixin,
# NoIdAclMixin) + the custom-__acl__ overrides in PerspectiveEntityAcl
# + LexicalViewAcl. Those mixins+overrides feed Pyramid's
# ACLAuthorizationPolicy.permits() for the ~50 REST routes with
# `permission='X'` decorators.
#
# Returns (Allow, Authenticated, action) tuples for each action the
# requesting user has on (subject, encoded_object). Plus the
# Published-perspective `Everyone` view+preview path (preserves
# anonymous-read semantics).
#
# Org-membership-derived permissions are NOT enumerated. Per Chunk 3
# OPL design (and Chunk 11.9 audit re-verified 2026-04-25), org→
# permissions subject-set rules were intentionally omitted.
# ---------------------------------------------------------------------

# Imported lazily inside functions to avoid circular import (models →
# permissions → models). The Client/DictionaryPerspective imports are
# already DBSession-bound so the indirection is cheap.


def acl_by_groups_keto(object_id, client_id, subject, request):
    """Keto-derived ACL. Returns (Allow, Authenticated, action) tuples
    + per-resource Everyone-view fast-path for Published perspectives.
    """
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.models import Client, DictionaryPerspective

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


def acl_by_groups_dispatch(object_id, client_id, subject, request):
    """Thin alias for acl_by_groups_keto."""
    return acl_by_groups_keto(object_id, client_id, subject, request)


def acl_by_groups_single_id_keto(object_id, subject, request):
    """Keto-derived single-int ACL (organization namespace)."""
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.models import Client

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


def acl_by_groups_single_id_dispatch(object_id, subject, request):
    """Thin alias for acl_by_groups_single_id_keto."""
    return acl_by_groups_single_id_keto(object_id, subject, request)


def acl_by_subject_override_keto(subject, request):
    """Keto-derived wildcard-only ACL (grant namespace)."""
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.models import Client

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


def acl_by_subject_override_dispatch(subject, request):
    """Thin alias for acl_by_subject_override_keto."""
    return acl_by_subject_override_keto(subject, request)
