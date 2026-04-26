"""Procedure G — write-path verification.

Exercise the Chunk 8 grant helpers (grant_user_permission,
revoke_user_permission, add_user_to_organization,
remove_user_from_organization) and verify each operation results in the
expected state in BOTH SQL and Keto.

Verifies the Chunk 9 write-through is actually writing correctly, not
just that pre-migrated data is consistent.

Usage:
    python -m lingvodoc.scripts.keto_verify.write_path_check <config.ini> \\
        [--mode dual|keto]

Modes:
- dual (default): full check, SQL+Keto symmetry assumed (the historic
  Chunk 9-11.5 SHADOW-mode era assertions).
- keto: cutover-aware. Skips SQL-side write assertions that are
  intentionally not satisfied under KETO_ENABLED=true (where
  grant_dispatch routes to grant_keto and SQL stays stale by design).
  See plans/2026_04_14_keto_permissions/cutover_rehearsal_protocol.md
  "Note on Procedure G under KETO_ENABLED=true". Use this mode when
  the target stack is in cutover (KETO_ENABLED=true) — the run still
  exercises the Keto-side write path; the SQL-side assertions are
  flipped from "must pass" to "must skip".

Uses a dedicated test user (User.id=1, admin) + synthetic high-number
subject_ids to avoid colliding with real grants. Cleans up after each
test by reverting the grant. Rolls back the transaction at end so no
permanent state changes.
"""

import argparse
import logging
import sys

import pyramid.paster as paster
import transaction


def main():
    parser = argparse.ArgumentParser(description='Procedure G — write-path verification')
    parser.add_argument('config', help='Path to development.ini / production.ini')
    parser.add_argument('--mode', choices=('dual', 'keto'), default='dual',
                        help='Assertion polarity. dual = full SQL+Keto checks '
                             '(SHADOW era). keto = skip SQL-side write asserts '
                             'that are intentionally stale under KETO_ENABLED.')
    args = parser.parse_args()
    config_path = args.config
    keto_mode = (args.mode == 'keto')
    pyramid_env = paster.bootstrap(config_path)
    paster.setup_logging(config_path)
    log = logging.getLogger('keto-verify-G')
    log.info('[keto-verify-G] running in mode=%s', args.mode)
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
        grant_user_permissions_bulk,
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
    skipped = 0

    def assert_(cond, label, detail=''):
        nonlocal failed, passed
        if cond:
            passed += 1
            log.info('[keto-verify-G] PASS  %s  %s', label, detail)
        else:
            failed += 1
            log.error('[keto-verify-G] FAIL  %s  %s', label, detail)

    def assert_dual_only(cond, label, detail=''):
        """SQL-side write assertion that's only valid in dual-write mode.
        Skipped when --mode keto since dispatch routes to grant_keto
        which intentionally doesn't update SQL."""
        nonlocal skipped
        if keto_mode:
            skipped += 1
            log.info('[keto-verify-G] SKIP  %s  %s  (--mode keto: SQL '
                     'write intentionally not exercised under KETO_ENABLED)',
                     label, detail)
            return
        assert_(cond, label, detail)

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
    assert_dual_only(sql_group is not None, 'grant_user_permission: SQL Group row created')
    assert_dual_only(sql_group is not None and user in sql_group.users,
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
        # Per decision 2026-04-26 (rationale.md "Org-membership: revert to
        # SQL"), org membership is SQL-only — no Keto mirror. The previous
        # `keto_client.check('organization', ..., 'members', ...)` assertion
        # is gone because the relation no longer exists in the OPL.

        # If user was already a member, clean up: don't remove, they were there
        # before the test. If newly added, remove.
        if not was_member:
            log.info('[keto-verify-G] Test 4: remove_user_from_organization cleanup')
            remove_user_from_organization(user, org)
            DBSession.flush()
            assert_(user not in org.users,
                    'remove_user_from_organization: SQL user gone from org.users')

    # ---- Test 5: grant_user_permissions_bulk → SQL bulk-insert + Keto mirror ----
    # The bulk variant is called from views/v2/sync.py:285 (the one
    # Chunk-6-surveyed raw-SQL caller, refactored to a helper in Chunk 8).
    # Test exercises the same SQL bulk-insert path + the _keto_tuples_for_bulk_entries
    # mirror to confirm Chunk 9 write-through is wired correctly for the bulk shape.
    log.info('[keto-verify-G] Test 5: grant_user_permissions_bulk on synthetic group')

    # Need a fresh Group row to insert into (one not already linked to user 1).
    # Easiest: create an ephemeral basegroup-rooted Group on a different
    # synthetic dictionary subject. Reuse target_dict but a different basegroup
    # to avoid colliding with Test 1/2's Group row.
    bulk_basegroup = (
        DBSession.query(BaseGroup)
        .filter_by(subject='dictionary', action='delete')
        .first())
    if bulk_basegroup is None:
        log.warning('[keto-verify-G] no dictionary/delete basegroup; skipping bulk test')
    else:
        # Find or create a Group row for (bulk_basegroup, target_dict) — bulk_insert
        # operates on (user_id, group_id) pairs so the Group must exist already.
        bulk_group = (
            DBSession.query(Group)
            .filter_by(base_group_id=bulk_basegroup.id,
                       subject_client_id=synth_cid, subject_object_id=synth_oid)
            .first())
        if bulk_group is None:
            # Create one directly (bypass grant helpers — we want to test
            # the bulk path with a pre-existing Group). Use grant_user_permission
            # to set up the Group, then delete the user_to_group_association
            # row we just created so we can re-insert via the bulk path.
            grant_user_permission(user, bulk_basegroup, subject_id=(synth_cid, synth_oid))
            DBSession.flush()
            bulk_group = (
                DBSession.query(Group)
                .filter_by(base_group_id=bulk_basegroup.id,
                           subject_client_id=synth_cid, subject_object_id=synth_oid)
                .first())
            # Remove only the SQL association + Keto tuple, keep the Group row
            DBSession.execute(user_to_group_association.delete().where(
                (user_to_group_association.c.user_id == user.id) &
                (user_to_group_association.c.group_id == bulk_group.id)))
            keto_client.delete_tuple(bulk_basegroup.subject,
                                     f'{synth_cid}_{synth_oid}',
                                     bulk_basegroup.action, user.id)
            DBSession.flush()

        # Now exercise the bulk path: insert (user.id, bulk_group.id) via bulk helper.
        grant_user_permissions_bulk([(user.id, bulk_group.id)])
        DBSession.flush()

        # Verify SQL: row in user_to_group_association
        sql_count = DBSession.execute(
            user_to_group_association.select().where(
                (user_to_group_association.c.user_id == user.id) &
                (user_to_group_association.c.group_id == bulk_group.id))
        ).rowcount
        assert_dual_only(sql_count == 1,
                'grant_user_permissions_bulk: SQL row inserted',
                f'rowcount={sql_count}')

        # Verify Keto: tuple mirrored
        keto_result = keto_client.check(bulk_basegroup.subject,
                                        f'{synth_cid}_{synth_oid}',
                                        bulk_basegroup.action, user.id)
        assert_(keto_result, 'grant_user_permissions_bulk: Keto check returns True')

        # Cleanup: delete SQL row + Keto tuple (don't leave bulk-test residue)
        DBSession.execute(user_to_group_association.delete().where(
            (user_to_group_association.c.user_id == user.id) &
            (user_to_group_association.c.group_id == bulk_group.id)))
        try:
            keto_client.delete_tuple(bulk_basegroup.subject,
                                     f'{synth_cid}_{synth_oid}',
                                     bulk_basegroup.action, user.id)
        except Exception:
            pass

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

    if keto_mode and skipped > 0:
        log.info('[keto-verify-G] DONE: %d passed, %d failed, %d SKIPPED '
                 '(--mode keto: SQL-side write asserts intentionally skipped)',
                 passed, failed, skipped)
    else:
        log.info('[keto-verify-G] DONE: %d passed, %d failed', passed, failed)
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
