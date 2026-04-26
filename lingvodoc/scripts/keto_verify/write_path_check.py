"""Procedure G — write-path verification (post-Chunk-12).

Exercises the Chunk 12 grant helpers (grant_user_permission_by_pair,
revoke_user_permission_by_pair, add_user_to_organization,
remove_user_from_organization) and verifies each operation produces the
expected Keto state (and SQL state for org membership, which stayed
SQL-only per the 2026-04-26 decision).

Post-Chunk-12: BaseGroup / Group / user_to_group_association tables
are gone. The Chunk 11.5-era dual-write SQL+Keto verification doesn't
apply anymore; this script verifies the Keto-only path still works.

The legacy `--mode dual|keto` flag is preserved for invocation
compatibility but ignored: every check is Keto-only.

Usage:
    python -m lingvodoc.scripts.keto_verify.write_path_check <config.ini> [--mode dual|keto]

Uses User.id=1 (admin) + a synthetic subject_id derived from a real
Dictionary row (Group rows had FK constraints; in current Keto-only
state we still pick a real dictionary so the test approximates real
runtime grants). Cleans up after each test by reverting the grant.
Rolls back the SQL transaction at end so no permanent state changes.
"""

import argparse
import logging
import sys

import pyramid.paster as paster
import transaction


def main():
    parser = argparse.ArgumentParser(description='Procedure G — write-path verification (post-Chunk-12)')
    parser.add_argument('config', help='Path to development.ini / production.ini')
    parser.add_argument('--mode', choices=('dual', 'keto'), default='keto',
                        help='Legacy flag preserved for invocation compatibility; '
                             'all checks are Keto-only post-Chunk-12.')
    args = parser.parse_args()
    config_path = args.config
    pyramid_env = paster.bootstrap(config_path)
    paster.setup_logging(config_path)
    log = logging.getLogger('keto-verify-G')
    log.info('[keto-verify-G] running post-Chunk-12 (Keto-only write checks)')
    request = pyramid_env['request']

    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc import keto_client
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.acl import check_keto
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.models import (
        Client,
        DBSession,
        Dictionary,
        Organization,
        User,
    )
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.permissions import (
        add_user_to_organization,
        grant_user_permission_by_pair,
        remove_user_from_organization,
        revoke_user_permission_by_pair,
    )

    # Pick a real User + Client for the test.
    user = DBSession.query(User).filter_by(id=1).first()
    client = DBSession.query(Client).filter_by(user_id=1).first()
    if not user or not client:
        log.error('[keto-verify-G] admin user/client not found; cannot run.')
        return 1

    # Pick a real existing dictionary id to use as the subject.
    target_dict = (
        DBSession.query(Dictionary)
        .filter(Dictionary.marked_for_deletion == False)
        .first())
    if target_dict is None:
        log.error('[keto-verify-G] no dictionary in DB; cannot run.')
        return 1
    synth_cid, synth_oid = target_dict.client_id, target_dict.object_id

    # Fixed (subject, action) used across grant/revoke smoke.
    SUBJECT, ACTION = 'dictionary', 'edit'
    synth_tuple_repr = f'{SUBJECT}:{synth_cid}_{synth_oid}#{ACTION}@User:{user.id}'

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

    # ---- Test 1: grant_user_permission_by_pair → Keto tuple appears ----
    log.info('[keto-verify-G] Test 1: grant_user_permission_by_pair on synthetic (%s, %s)',
             synth_cid, synth_oid)
    grant_user_permission_by_pair(user, SUBJECT, ACTION,
                                  subject_id=(synth_cid, synth_oid))

    keto_result = keto_client.check(SUBJECT,
                                    f'{synth_cid}_{synth_oid}',
                                    ACTION, user.id)
    assert_(keto_result, 'grant_user_permission_by_pair: Keto check returns True',
            f'tuple={synth_tuple_repr}')

    # End-to-end via check_keto (which includes pre-checks)
    ck = check_keto(client.id, request, ACTION, SUBJECT,
                    (synth_cid, synth_oid))
    assert_(ck, 'grant_user_permission_by_pair: check_keto returns True')

    # ---- Test 2: revoke_user_permission_by_pair → Keto tuple gone ----
    log.info('[keto-verify-G] Test 2: revoke_user_permission_by_pair on same synth')
    revoke_user_permission_by_pair(user, SUBJECT, ACTION,
                                   subject_id=(synth_cid, synth_oid))

    keto_result = keto_client.check(SUBJECT,
                                    f'{synth_cid}_{synth_oid}',
                                    ACTION, user.id)
    assert_(not keto_result, 'revoke_user_permission_by_pair: Keto check returns False')

    # ---- Test 3: add_user_to_organization (SQL-only post-revert) ----
    log.info('[keto-verify-G] Test 3: add_user_to_organization + verify')
    org = DBSession.query(Organization).first()
    if org is None:
        log.warning('[keto-verify-G] no organization in DB; skipping org tests')
    else:
        was_member = user in org.users
        add_user_to_organization(user, org)
        DBSession.flush()
        assert_(user in org.users,
                'add_user_to_organization: SQL user in org.users',
                f'(was_already_member={was_member})')

        # If newly added, exercise removal too.
        if not was_member:
            log.info('[keto-verify-G] Test 4: remove_user_from_organization')
            remove_user_from_organization(user, org)
            DBSession.flush()
            assert_(user not in org.users,
                    'remove_user_from_organization: SQL user gone from org.users')

    # ---- Cleanup: delete the synthetic Keto tuple defensively ----
    try:
        keto_client.delete_tuple(SUBJECT,
                                 f'{synth_cid}_{synth_oid}',
                                 ACTION, user.id)
    except Exception:
        pass

    log.info('[keto-verify-G] rolling back SQL transaction (no permanent state changes).')
    transaction.abort()

    log.info('[keto-verify-G] DONE: %d passed, %d failed (Keto-only post-Chunk-12)',
             passed, failed)
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
