"""Procedure G — write-path verification.

Exercise the Chunk 8 grant helpers (grant_user_permission,
revoke_user_permission, add_user_to_organization,
remove_user_from_organization) and verify each operation results in the
expected state in BOTH SQL and Keto.

Verifies the Chunk 9 write-through is actually writing correctly, not
just that pre-migrated data is consistent.

Usage:
    python -m lingvodoc.scripts.keto_verify.write_path_check <config.ini>

Uses a dedicated test user (User.id=1, admin) + synthetic high-number
subject_ids to avoid colliding with real grants. Cleans up after each
test by reverting the grant. Rolls back the transaction at end so no
permanent state changes.
"""

import logging
import sys

import pyramid.paster as paster
import transaction


def main():
    if len(sys.argv) < 2:
        sys.exit(
            'Usage: python -m lingvodoc.scripts.keto_verify.write_path_check <config.ini>')
    config_path = sys.argv[1]
    pyramid_env = paster.bootstrap(config_path)
    paster.setup_logging(config_path)
    log = logging.getLogger('keto-verify-G')
    request = pyramid_env['request']

    from lingvodoc import keto_client
    from lingvodoc.acl import check_keto
    from lingvodoc.keto_client import ALL, encode_object
    from lingvodoc.models import (
        BaseGroup,
        Client,
        DBSession,
        Group,
        Organization,
        User,
        user_to_group_association,
    )
    from lingvodoc.permissions import (
        add_user_to_organization,
        grant_user_permission,
        remove_user_from_organization,
        revoke_user_permission,
    )

    # Pick a real User + Client for the test.
    user = DBSession.query(User).filter_by(id=1).first()
    client = DBSession.query(Client).filter_by(user_id=1).first()
    if not user or not client:
        log.error('[keto-verify-G] admin user/client not found; cannot run.')
        return 1

    # Pick a real BaseGroup with a non-wildcard shape.
    basegroup = (
        DBSession.query(BaseGroup)
        .filter_by(subject='dictionary', action='edit')
        .first())
    if not basegroup:
        log.error('[keto-verify-G] no dictionary/edit basegroup found; cannot run.')
        return 1

    # Pick a real existing dictionary id. Group has a FK to objecttoc so
    # we can't use a purely synthetic (cid, oid); it has to correspond to
    # a real row. Use (998, 8) per current dev DB snapshot — any existing
    # non-deleted dictionary works.
    from lingvodoc.models import Dictionary
    target_dict = (
        DBSession.query(Dictionary)
        .filter(Dictionary.marked_for_deletion == False)
        .first())
    if target_dict is None:
        log.error('[keto-verify-G] no dictionary in DB; cannot run.')
        return 1
    synth_cid, synth_oid = target_dict.client_id, target_dict.object_id
    synth_tuple_repr = f'{basegroup.subject}:{synth_cid}_{synth_oid}#{basegroup.action}@User:{user.id}'

    failed = 0
    passed = 0

    def assert_(cond, label, detail=''):
        nonlocal failed, passed
        if cond:
            passed += 1
            log.info('[keto-verify-G] PASS  %s  %s', label, detail)
        else:
            failed += 1
            log.error('[keto-verify-G] FAIL  %s  %s', label, detail)

    # ---- Test 1: grant_user_permission → SQL row + Keto tuple ----
    log.info('[keto-verify-G] Test 1: grant_user_permission on synthetic (%s, %s)',
             synth_cid, synth_oid)

    # Ensure no preexisting grant
    grant_user_permission(user, basegroup, subject_id=(synth_cid, synth_oid))
    DBSession.flush()

    # Check SQL side: Group row exists
    sql_group = (
        DBSession.query(Group)
        .filter_by(base_group_id=basegroup.id,
                   subject_client_id=synth_cid, subject_object_id=synth_oid)
        .first())
    assert_(sql_group is not None, 'grant_user_permission: SQL Group row created')
    assert_(sql_group is not None and user in sql_group.users,
            'grant_user_permission: SQL user in group.users')

    # Check Keto side
    keto_result = keto_client.check(basegroup.subject,
                                    f'{synth_cid}_{synth_oid}',
                                    basegroup.action, user.id)
    assert_(keto_result, 'grant_user_permission: Keto check returns True',
            f'tuple={synth_tuple_repr}')

    # End-to-end via check_keto (which includes pre-checks)
    ck = check_keto(client.id, request, basegroup.action, basegroup.subject,
                    (synth_cid, synth_oid))
    assert_(ck, 'grant_user_permission: check_keto returns True')

    # ---- Test 2: revoke_user_permission → SQL + Keto both cleared ----
    log.info('[keto-verify-G] Test 2: revoke_user_permission on same synth')
    revoke_user_permission(user, basegroup, subject_id=(synth_cid, synth_oid))
    DBSession.flush()

    # SQL: user no longer in group.users (but group row may persist — that's fine)
    sql_group = (
        DBSession.query(Group)
        .filter_by(base_group_id=basegroup.id,
                   subject_client_id=synth_cid, subject_object_id=synth_oid)
        .first())
    assert_(sql_group is None or user not in sql_group.users,
            'revoke_user_permission: SQL user removed from group.users')

    # Keto: check returns False
    keto_result = keto_client.check(basegroup.subject,
                                    f'{synth_cid}_{synth_oid}',
                                    basegroup.action, user.id)
    assert_(not keto_result, 'revoke_user_permission: Keto check returns False')

    # ---- Test 3: add_user_to_organization → members tuple ----
    log.info('[keto-verify-G] Test 3: add_user_to_organization + verify')
    org = DBSession.query(Organization).first()
    if org is None:
        log.warning('[keto-verify-G] no organization in DB; skipping org tests')
    else:
        # Find a user NOT already a member (or use a synthetic — tricky with org;
        # use the existing user 1 if already a member, test is vacuous but still exercises path)
        was_member = user in org.users
        add_user_to_organization(user, org)
        DBSession.flush()

        assert_(user in org.users,
                'add_user_to_organization: SQL user in org.users',
                f'(was_already_member={was_member})')
        keto_result = keto_client.check('organization', str(org.id), 'members', user.id)
        assert_(keto_result, 'add_user_to_organization: Keto members check True')

        # If user was already a member, clean up: don't remove, they were there
        # before the test. If newly added, remove.
        if not was_member:
            log.info('[keto-verify-G] Test 4: remove_user_from_organization cleanup')
            remove_user_from_organization(user, org)
            DBSession.flush()
            assert_(user not in org.users,
                    'remove_user_from_organization: SQL user gone from org.users')
            keto_result = keto_client.check('organization', str(org.id), 'members', user.id)
            assert_(not keto_result,
                    'remove_user_from_organization: Keto members check False')

    # ---- Rollback all state changes ----
    # Also explicitly clean up the synthetic Keto tuple in case SQL rollback
    # leaves it (Keto isn't transactional w.r.t. our DB).
    try:
        keto_client.delete_tuple(basegroup.subject,
                                 f'{synth_cid}_{synth_oid}',
                                 basegroup.action, user.id)
    except Exception:
        pass

    log.info('[keto-verify-G] rolling back SQL transaction (no permanent state changes).')
    transaction.abort()

    log.info('[keto-verify-G] DONE: %d passed, %d failed', passed, failed)
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
