
# Standard library imports.

import logging

# Project imports.

from lingvodoc.models import (
    Client,
    DBSession,
    DictionaryPerspective)


# Setting up logging.
log = logging.getLogger(__name__)


# Module-level configuration flags, set from ini via configure().
#
# Post-Chunk-12 (alembic drop landed): the SQL permission backend is
# physically gone (BaseGroup / Group / user_to_group_association tables
# dropped). check_dispatch() unconditionally routes through check_keto()
# and the flags no longer have a backend to switch between. They are
# preserved as decorative module attributes so existing ini files with
# `[keto] enabled = true|false` continue to load without error and so
# any external monitoring tooling that reads them keeps working.
#
# Setting `[keto] enabled = false` in production ini post-Chunk-12 is
# inert: it doesn't roll back to SQL (which no longer exists). Rollback
# requires a backup-restore (see reference/restore_from_backup.md).
KETO_ENABLED = False
SHADOW_MODE = False


def configure(shadow_mode=None, enabled=None):
    """Apply ini-derived ACL configuration.

    Called from lingvodoc/__init__.py when reading the [keto] section.
    Post-Chunk-12: kept as a no-op-flag-setter for backward compatibility
    with existing ini files; the values are stored on module attrs but
    not consulted by check_dispatch.
    """
    global SHADOW_MODE, KETO_ENABLED
    if shadow_mode is not None:
        if isinstance(shadow_mode, str):
            shadow_mode = shadow_mode.strip().lower() in ('true', '1', 'yes', 'on')
        SHADOW_MODE = bool(shadow_mode)
    if enabled is not None:
        if isinstance(enabled, str):
            enabled = enabled.strip().lower() in ('true', '1', 'yes', 'on')
        KETO_ENABLED = bool(enabled)


def check_dispatch(client_id, request, action, subject, subject_id):
    """Permission-check entry point. Post-Chunk-12: thin alias over
    check_keto (the only backend that exists post-alembic-drop)."""
    return check_keto(client_id, request, action, subject, subject_id)


def check_dispatch_for_user(user, action, subject, subject_id):
    """User-form permission check. Post-Chunk-12: thin alias over
    check_keto_for_user (the only backend that exists post-alembic-drop)."""
    return check_keto_for_user(user, action, subject, subject_id)


def get_effective_client_id(client_id, request):
    """
    Returns client id to be used for permission checking.
    """

    if request.registry.settings.get("desktop") and request.registry.settings["desktop"].get("desktop"):
        return request.cookies.get('client_id')

    else:
        return client_id


def check_keto(client_id, request, action, subject, subject_id):
    """
    Keto-backed permission check. Post-Chunk-12: the only check backend.

    See plans/2026_04_14_keto_permissions/plan.md, Chunk 7, for the full design.
    Three pre-checks (anonymous Published-view, approve_entities bypass,
    deactivated-user deny) execute first. The main grant lookup uses Keto's
    BatchCheck of (specific-object, __all__-wildcard) per Chunk 1.
    """

    client_id = get_effective_client_id(client_id, request)

    try:
        user = Client.get_user_by_client_id(client_id)
    except:
        user = None

    # Pre-check 1: anonymous user → only allowed for view/preview on
    # Published / Limited-access perspectives.
    if not client_id or not user:

        if not isinstance(subject_id, (list, tuple)):
            return False

        subject_client_id, subject_object_id = subject_id[:2]

        perspective = DBSession.query(DictionaryPerspective).filter_by(
            client_id=subject_client_id, object_id=subject_object_id).first()

        return (perspective and
            (perspective.state == 'Published' or perspective.state == 'Limited access') and
            (action == 'view' or action == 'preview'))

    return check_keto_for_user(user, action, subject, subject_id)


def check_keto_for_user(user, action, subject, subject_id):
    """User-form overload of check_keto — same semantics from the user
    onwards. Use when caller already has a User instance and no Pyramid
    request (scripts, ad-hoc tools).

    Skips: get_effective_client_id + anonymous-user handling (anonymous
    makes no sense when you have a user).

    Includes: approve_entities bypass + deactivated-user gate + Keto
    BatchCheck of (specific-object, __all__) per Chunk 1.
    """
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc import keto_client

    # Pre-check 2: approve_entities perspective-state bypass.
    if subject == 'approve_entities' and isinstance(subject_id, (list, tuple)):
        perspective = DictionaryPerspective.get(subject_id)
        if (perspective and
            (perspective.state == 'Published' or perspective.state == 'Limited access') and
            (action == 'view' or action == 'preview')):
            return True

    # Pre-check 3: deactivated-user deny gate (any non-view action).
    if not user.is_active and action != 'view':
        return False

    # Main check: BatchCheck of (specific-object, __all__) per Chunk 1.
    # Note: no by-organization fallback — organization_to_group_association
    # was empty in the source DB, so org-mediated grants don't exist in Keto
    # either. If they're re-enabled in the future, namespaces.ts and this
    # function both need updates (see plan.md Chunk 3 future-use comment).
    specific_obj = keto_client.encode_object(subject_id)
    entries = [
        (subject, specific_obj,        action, user.id),
        (subject, keto_client.ALL,     action, user.id),
    ]
    return any(keto_client.batch_check(entries))
