
# Standard library imports.

import logging

# Library imports.

from pyramid.security import forget

from sqlalchemy import (
    literal,
    or_)

from sqlalchemy.orm import joinedload

# Project imports.

from lingvodoc.models import (
    acl_by_groups,
    acl_by_groups_single_id,
    BaseGroup,
    Client,
    DBSession,
    DictionaryPerspective,
    Group,
    organization_to_group_association,
    User,
    user_to_group_association,
    user_to_organization_association)


# Setting up logging.
log = logging.getLogger(__name__)


# Module-level configuration flags, set from ini via configure().
#
# KETO_ENABLED: when True, check_dispatch() routes through check_keto()
#   directly. This is the post-Chunk-10-cutover production answer.
# SHADOW_MODE: when True (and KETO_ENABLED False), check_dispatch() routes
#   through check_shadow() — runs check_direct + check_keto in parallel,
#   logs mismatches, returns check_direct's answer. Pre-Chunk-10 diagnostic.
# Default both False → check_direct (legacy, pre-Keto behavior).
#
# Precedence: KETO_ENABLED > SHADOW_MODE > default. The flags represent
# successive states of the same migration (off → shadow-validate → cut-over),
# not parallel modes; if both are accidentally set, KETO_ENABLED (the
# production switch) wins. To roll back from cutover, flip KETO_ENABLED
# back to false; SHADOW_MODE can re-engage shadow comparison if desired
# for diagnosis.
KETO_ENABLED = False
SHADOW_MODE = False


def configure(shadow_mode=None, enabled=None):
    """Apply ini-derived ACL configuration.

    Called from lingvodoc/__init__.py when reading the [keto] section.
    String values from ini get coerced to bools (case-insensitive
    'true'/'false'/'1'/'0'/'yes'/'no'/'on'/'off').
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
    """Permission-check dispatcher honoring module-level config flags.

    Called from the 3 enforcement call sites (query.py acl_check_if cache
    wrapper + merge.py create/delete on lexical_entries_and_entities).
    Picks the right backend based on configure()-set flags:

    - KETO_ENABLED  → check_keto    (Chunk 10 cutover; production answer)
    - SHADOW_MODE   → check_shadow  (Chunk 11 pre-cutover validation)
    - default       → check_direct  (legacy, pre-Keto baseline)

    Keeping check_direct/check_keto/check_shadow as pure functions makes
    them independently testable; this dispatcher is the only place that
    consults runtime config.
    """
    if KETO_ENABLED:
        return check_keto(client_id, request, action, subject, subject_id)
    if SHADOW_MODE:
        return check_shadow(client_id, request, action, subject, subject_id)
    return check_direct(client_id, request, action, subject, subject_id)


def check_dispatch_for_user(user, action, subject, subject_id):
    """User-form overload of check_dispatch — for callers that already
    have a User instance and no Pyramid request (scripts, ad-hoc tools).

    Skips the (client_id, request) → user resolution + anonymous-user
    handling (anonymous makes no sense when you already have a user).
    All other semantics are identical to check_dispatch: same dispatch
    flag precedence, same backends, same return shape.

    See _for_user variants of check_direct / check_keto / check_shadow
    for per-backend details.
    """
    if KETO_ENABLED:
        return check_keto_for_user(user, action, subject, subject_id)
    if SHADOW_MODE:
        return check_shadow_for_user(user, action, subject, subject_id)
    return check_direct_for_user(user, action, subject, subject_id)


def get_effective_client_id(client_id, request):
    """
    Returns client id to be used for permission checking.
    """

    if request.registry.settings.get("desktop") and request.registry.settings["desktop"].get("desktop"):
        return request.cookies.get('client_id')

    else:
        return client_id

def groupfinder(client_id, request, factory = None, subject = None):

    client_id = get_effective_client_id(client_id, request)

    if not client_id:
        return None

    try:
        factory = factory or request.matched_route.factory
    except AttributeError as e:
        pass

    if not subject:
        try:
            subject = factory.get_subject()
        except AttributeError as e:
            pass

    if not subject or subject == 'no op subject':
        try:
            user = DBSession.query(User) \
                        .join(Client) \
                        .filter(Client.id == client_id).first()

        except AttributeError as e:
                log.error('forget in acl.py')
                forget(request)
                return None

        groupset = set()
        if user is not None and user.id == 1:
            groupset.add('Admin')
        return groupset

    try:
        user = DBSession.query(User) \
                        .join(Client) \
                        .filter(Client.id == client_id).first()

        groups = DBSession.query(Group)\
            .join(BaseGroup)\
            .join(Group.users)\
            .options(joinedload('BaseGroup')) \
            .filter(User.id == user.id)
        if subject:
            groups = groups.filter(BaseGroup.subject == subject)
        groups = groups.all()

    except AttributeError as e:
            log.error('forget in acl.py')
            forget(request)
            return None

    if not user:
        return None

    groupset = set()

    if user.id == 1:
        groupset.add('Admin')

    for group in groups:
        base_group = group.BaseGroup

        # If the user is deactivated, we won't allow any actions except for viewing.

        if not user.is_active and base_group.action != 'view':
            continue

        if group.subject_override:
            group_name = base_group.action + ":" + base_group.subject + ":" + str(group.subject_override)

        else:
            if group.subject_client_id:
                group_name = base_group.action + ":" + base_group.subject \
                             + ":" + str(group.subject_client_id) + ":" + str(group.subject_object_id)
            else:
                 group_name = base_group.action + ":" + base_group.subject \
                             + ":" + str(group.subject_object_id)

        groupset.add(group_name)

    for org in user.organizations:
        for group in org.groups:
            base_group = group.BaseGroup

            # If the user is deactivated, we won't allow any actions except for viewing.

            if not user.is_active and base_group.action != 'view':
                continue

            if group.subject_override:
                group_name = base_group.action + ":" + base_group.subject + ":" + str(group.subject_override)
            else:
                group_name = base_group.action + ":" + base_group.subject \
                             + ":" + str(group.subject_client_id) + ":" + str(group.subject_object_id)

            groupset.add(group_name)

    log.debug("GROUPSET: %d, %s", len(groupset), list(sorted(groupset)))
    return groupset # todo: caching


def check(client_id, request, action, subject, subject_id):
    """
    Checks if a given action on a given subject is permitted for the specified client.
    """

    principal_set = groupfinder(
        client_id, request, subject = subject)

    # Subject is specified by a single object_id.

    if isinstance(subject_id, int):
        acl_list = acl_by_groups_single_id(subject_id, subject)

    # Subject is specified by a client_id/object_id pair.

    elif isinstance(subject_id, (list, tuple)):
        acl_list = acl_by_groups(subject_id[1], subject_id[0], subject)

    # Ok, just trying something.

    else:
        acl_list = acl_by_groups(None, None, subject)

    # And now checking, see pyramid/authorization.py, method 'permits' of class 'ACLAuthorizationPolicy' for
    # reference.

    for acl_action, acl_principal, acl_permission in acl_list:
        if acl_principal in principal_set:

            # Checking carefully, because acl_permission can be, for example, special ALL_PERMISSIONS
            # object.
            
            if not hasattr(acl_permission, '__iter__'):
                if acl_permission == action:
                    return True

            elif action in acl_permission:
                return True

    return False


def check_direct(client_id, request, action, subject, subject_id):
    """
    Checks if a given action on a given subject is permitted for the specified client, accesses DB directly,
    so should be faster.
    """

    client_id = get_effective_client_id(client_id, request)

    try:
        user = Client.get_user_by_client_id(client_id)

    except:
        return False

    if (not client_id or
        not user):

        # Special case for perspective, we allow anonymous view access based on perspective state.

        if not isinstance(subject_id, (list, tuple)):
            return False

        subject_client_id, subject_object_id = subject_id[:2]

        perspective = DBSession.query(DictionaryPerspective).filter_by(
            client_id = subject_client_id, object_id = subject_object_id).first()

        return (perspective and
            (perspective.state == 'Published' or perspective.state == 'Limited access') and
            (action == 'view' or action == 'preview'))

    return check_direct_for_user(user, action, subject, subject_id)


def check_direct_for_user(user, action, subject, subject_id):
    """User-form overload of check_direct — same semantics from the user
    onwards. Use when caller already has a User instance and no Pyramid
    request (scripts, ad-hoc tools).

    Skips: get_effective_client_id resolution + anonymous-user perspective-state
    bypass (no anonymous-user case applies when you have a user).

    Includes: approve_entities perspective-state bypass + deactivated-user
    deny gate + main grant lookup (same as check_direct's user-side body).
    """
    # Subject is specified by a client_id/object_id pair.

    if isinstance(subject_id, (list, tuple)):

        # Special case for 'approve_entities' perspective subject, permission depends on perspective's
        # state, see function acls_by_groups() in models.py.

        if subject == 'approve_entities':

            perspective = DictionaryPerspective.get(subject_id)

            if (perspective and
                (perspective.state == 'Published' or perspective.state == 'Limited access') and
                (action == 'view' or action == 'preview')):

                return True

        # If the user is deactivated, we won't allow any actions except for viewing.

        if not user.is_active and action != 'view':
            return False

        # Ok, checking as usual, first through by-user permissions...
        #
        # NOTE: using exists() as tests have shown it's slightly faster than limit-count-based method, see
        # gql_entity.py, CreateEntity mutation.

        user_query = (

            DBSession

                .query(literal(1))

                .filter(
                    BaseGroup.subject == subject,
                    BaseGroup.action == action,
                    Group.base_group_id == BaseGroup.id,

                    or_(Group.subject_override,
                        Group.subject_id == subject_id),

                    user_to_group_association.c.user_id == user.id,
                    user_to_group_association.c.group_id == Group.id))

        user_exists = (

            DBSession
                .query(user_query.exists())
                .scalar())

        if user_exists:
            return True

        # ...and then through by-organization permissions.

        organization_query = (

            DBSession

                .query(literal(1))

                .filter(
                    BaseGroup.subject == subject,
                    BaseGroup.action == action,
                    Group.base_group_id == BaseGroup.id,

                    or_(Group.subject_override,
                        Group.subject_id == subject_id),

                    user_to_organization_association.c.user_id == user.id,
                    organization_to_group_association.c.organization_id ==
                        user_to_organization_association.c.organization_id,
                    organization_to_group_association.c.group_id == Group.id))

        return (

            DBSession
                .query(organization_query.exists())
                .scalar())

    # Subject is specified by a single object_id.

    elif isinstance(subject_id, int):

        subject_object_id = subject_id

        # If the user is deactivated, we won't allow any actions except for viewing.

        if not user.is_active and action != 'view':
            return False

        # Checking as usual, first through by-user permissions...

        user_query = (

            DBSession

                .query(literal(1))

                .filter(
                    BaseGroup.subject == subject,
                    BaseGroup.action == action,
                    Group.base_group_id == BaseGroup.id,

                    or_(Group.subject_override,
                        Group.subject_object_id == subject_object_id),

                    user_to_group_association.c.user_id == user.id,
                    user_to_group_association.c.group_id == Group.id))

        user_exists = (

            DBSession
                .query(user_query.exists())
                .scalar())

        if user_exists:
            return True

        # ...and then through by-organization permissions.

        organization_query = (

            DBSession

                .query(literal(1))

                .filter(
                    BaseGroup.subject == subject,
                    BaseGroup.action == action,
                    Group.base_group_id == BaseGroup.id,

                    or_(Group.subject_override,
                        Group.subject_object_id == subject_object_id),

                    user_to_organization_association.c.user_id == user.id,
                    organization_to_group_association.c.organization_id ==
                        user_to_organization_association.c.organization_id,
                    organization_to_group_association.c.group_id == Group.id))

        return (

            DBSession
                .query(organization_query.exists())
                .scalar())

    # There could be subjects with no id, because they don't exist yet.
    # In that case we only need to check if user is authorized to create this type of objects.

    else:

        # If the user is deactivated, we won't allow any actions except for viewing.

        if not user.is_active and action != 'view':
            return False

        user_query = (

            DBSession.

                query(literal(1))

                .filter(
                    BaseGroup.subject == subject,
                    BaseGroup.action == action,
                    Group.base_group_id == BaseGroup.id,
                    Group.subject_override,
                    user_to_group_association.c.user_id == user.id,
                    user_to_group_association.c.group_id == Group.id))

        # There probably shouldn't be organizations with admin permissions, so not checking through
        # organizations.

        return (

            DBSession
                .query(user_query.exists())
                .scalar())

    # Ok, we have a subject we do not know how to process, so we terminate with error.
    #
    # In the normal course of operation we shouldn't ever be able to reach this code, but if we somehow do,
    # we at least should know that something is not right.

    raise NotImplementedError


def check_keto(client_id, request, action, subject, subject_id):
    """
    Keto-backed equivalent of check_direct(). Same signature, same return type
    so call sites can swap one-to-one (Chunk 10 cutover).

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
    # is empty in the source DB, so org-mediated grants don't exist in Keto
    # either. If they're re-enabled in the future, namespaces.ts and this
    # function both need updates (see plan.md Chunk 3 future-use comment).
    specific_obj = keto_client.encode_object(subject_id)
    entries = [
        (subject, specific_obj,        action, user.id),
        (subject, keto_client.ALL,     action, user.id),
    ]
    return any(keto_client.batch_check(entries))



# ---------------------------------------------------------------------
# Shadow-mode wrapper (Keto migration plan Chunk 11)
# ---------------------------------------------------------------------


def check_shadow(client_id, request, action, subject, subject_id):
    """Run check_direct() and check_keto() in parallel; log mismatches.

    Returns check_direct()'s answer (production answer is unchanged
    during the shadow window). Used during Chunk 11's shadow window
    between Chunk 9 (Keto write-through live) and Chunk 10 (cutover
    flips reads to Keto).

    Activated by ini setting `[keto] shadow_mode = true|false`. The 3
    check_direct() call sites switch to check_shadow() during the
    shadow window, then to check_keto() at Chunk 10 cutover. The
    wrapper itself stays in the codebase as a debugging tool.

    See plan.md Chunk 11 for full design.
    """
    direct_answer = check_direct(client_id, request, action, subject, subject_id)

    try:
        keto_answer = check_keto(client_id, request, action, subject, subject_id)
    except Exception as exc:
        log.warning(
            "[keto-shadow] check_keto raised %s: client_id=%s action=%s subject=%s "
            "subject_id=%r — using check_direct answer (%r)",
            type(exc).__name__, client_id, action, subject, subject_id, direct_answer)
        return direct_answer

    if direct_answer != keto_answer:
        try:
            user_id = Client.get_user_by_client_id(client_id).id if client_id else None
        except Exception:
            user_id = None
        log.warning(
            "[keto-shadow] mismatch: subject=%s action=%s subject_id=%r "
            "user_id=%s direct=%s keto=%s",
            subject, action, subject_id, user_id, direct_answer, keto_answer)

    return direct_answer


def check_shadow_for_user(user, action, subject, subject_id):
    """User-form overload of check_shadow — runs check_direct_for_user +
    check_keto_for_user in parallel; logs mismatches; returns the direct
    answer. Same purpose as check_shadow; for callers without a request.
    """
    direct_answer = check_direct_for_user(user, action, subject, subject_id)

    try:
        keto_answer = check_keto_for_user(user, action, subject, subject_id)
    except Exception as exc:
        log.warning(
            "[keto-shadow] check_keto_for_user raised %s: user_id=%s action=%s "
            "subject=%s subject_id=%r — using check_direct answer (%r)",
            type(exc).__name__, user.id if user else None,
            action, subject, subject_id, direct_answer)
        return direct_answer

    if direct_answer != keto_answer:
        log.warning(
            "[keto-shadow] mismatch: subject=%s action=%s subject_id=%r "
            "user_id=%s direct=%s keto=%s",
            subject, action, subject_id,
            user.id if user else None, direct_answer, keto_answer)

    return direct_answer
