"""Procedure A — exhaustive grant-row sweep + self-test.

Iterates every (user_id, basegroup, subject, subject_id) grant in SQL
via user_to_group_association × Group × BaseGroup. For each, asserts
check_keto returns True.

Self-test (before the real sweep): deliberately remove a known Keto
tuple, confirm check_keto returns False for that specific grant, restore
the tuple. If self-test passes, trust the tool's output for the real
sweep.

Usage:
    python -m lingvodoc.scripts.keto_verify.exhaustive_grant_sweep \\
        <config.ini> [--limit-rows N] [--skip-self-test]

Catches migration encoding bugs on positive cases. Runtime-bounded via
--limit-rows (default: unlimited; process all ~445k grants).
"""

import argparse
import logging
import random
import sys
import time

import pyramid.paster as paster


def main():
    parser = argparse.ArgumentParser(
        description='Exhaustive grant-row sweep: every SQL grant must check True via check_keto.')
    parser.add_argument('config_path', help='Path to .ini config file.')
    parser.add_argument(
        '--limit-rows', type=int, default=None,
        help='Sample size (default: all ~445k grants).')
    parser.add_argument(
        '--skip-self-test', action='store_true',
        help='Skip the deliberate-mismatch self-test before the real sweep.')
    args = parser.parse_args()

    pyramid_env = paster.bootstrap(args.config_path)
    paster.setup_logging(args.config_path)
    log = logging.getLogger('keto-verify-A')
    request = pyramid_env['request']

    from lingvodoc import keto_client
    from lingvodoc.acl import check_keto
    from lingvodoc.keto_client import ALL, encode_object
    from lingvodoc.models import (
        BaseGroup,
        Client,
        DBSession,
        Group,
        User,
        user_to_group_association,
    )

    # ---- Self-test ----
    if not args.skip_self_test:
        log.info('[keto-verify-A] self-test: pick one grant, remove Keto tuple, verify check_keto returns False, restore...')
        # Find a plausible grant: any (user, group, basegroup) triple
        sample_row = (
            DBSession.query(
                BaseGroup.subject, BaseGroup.action,
                Group.subject_client_id, Group.subject_object_id, Group.subject_override,
                user_to_group_association.c.user_id)
            .join(Group, Group.base_group_id == BaseGroup.id)
            .join(user_to_group_association,
                  user_to_group_association.c.group_id == Group.id)
            .first())
        if sample_row is None:
            log.error('[keto-verify-A] self-test: no grants in SQL; cannot sample.')
            return 1
        subject, action, cid, oid, override, user_id = sample_row
        client = DBSession.query(Client).filter_by(user_id=user_id).first()
        if client is None:
            log.error('[keto-verify-A] self-test: no Client for user_id=%s.', user_id)
            return 1
        if override:
            obj = ALL
        elif cid is not None and oid is not None:
            obj = f"{cid}_{oid}"
        elif oid is not None:
            obj = str(oid)
        else:
            log.error('[keto-verify-A] self-test: malformed sample row.')
            return 1
        subject_id = None if override else ((cid, oid) if cid is not None else oid)

        # Remove the Keto tuple for this grant
        keto_client.delete_tuple(subject, obj, action, user_id)
        # Verify check_keto returns False
        result = check_keto(client.id, request, action, subject, subject_id)
        # Restore
        keto_client.write_tuples([(subject, obj, action, user_id)])
        if result:
            log.error(
                '[keto-verify-A] self-test FAIL: check_keto returned True after removing Keto tuple — '
                'tool would miss real mismatches. Aborting.')
            return 1
        log.info(
            '[keto-verify-A] self-test PASS: check_keto correctly returned False for removed tuple; tool is sensitive.')

    # ---- Real sweep ----
    log.info('[keto-verify-A] starting exhaustive grant sweep...')
    query = (
        DBSession.query(
            BaseGroup.subject, BaseGroup.action,
            Group.subject_client_id, Group.subject_object_id, Group.subject_override,
            user_to_group_association.c.user_id)
        .join(Group, Group.base_group_id == BaseGroup.id)
        .join(user_to_group_association,
              user_to_group_association.c.group_id == Group.id))
    if args.limit_rows:
        query = query.limit(args.limit_rows)

    # Cache client_id per user_id (many grants per user; one Client lookup per user).
    client_cache = {}
    # Cache is_active per user_id (for deactivated-gate filter).
    user_active_cache = {}

    def get_client_id(user_id):
        if user_id not in client_cache:
            client = DBSession.query(Client).filter_by(user_id=user_id).first()
            client_cache[user_id] = client.id if client else None
        return client_cache[user_id]

    def is_user_active(user_id):
        if user_id not in user_active_cache:
            u = DBSession.query(User).filter_by(id=user_id).first()
            user_active_cache[user_id] = bool(u and u.is_active)
        return user_active_cache[user_id]

    total = 0
    mismatches = 0
    skipped_no_client = 0
    skipped_deactivated_gate = 0  # inactive user + non-view: check_keto legitimately False
    start = time.monotonic()
    last_report = start

    for row in query.yield_per(500):
        subject, action, cid, oid, override, user_id = row
        total += 1
        client_id = get_client_id(user_id)
        if client_id is None:
            skipped_no_client += 1
            continue
        # Skip inactive users for non-view actions: check_keto's Pre-check 3
        # legitimately returns False. Not a mismatch.
        if action != 'view' and not is_user_active(user_id):
            skipped_deactivated_gate += 1
            continue
        subject_id = None if override else ((cid, oid) if cid is not None else oid)
        try:
            result = check_keto(client_id, request, action, subject, subject_id)
        except Exception as exc:
            log.error(
                '[keto-verify-A] check_keto raised %s on user=%s action=%s subject=%s subject_id=%r override=%s: %s',
                type(exc).__name__, user_id, action, subject, subject_id, override, exc)
            mismatches += 1
            continue
        if not result:
            if mismatches < 30:  # rate-limit to avoid log flood on bulk failures
                log.error(
                    '[keto-verify-A] FAIL grant not honored: user=%s client=%s action=%s subject=%s subject_id=%r override=%s',
                    user_id, client_id, action, subject, subject_id, override)
            mismatches += 1

        if time.monotonic() - last_report >= 2.0:
            log.info(
                '[keto-verify-A] progress: %d grants checked, %d mismatches, %d skipped-no-client, %d skipped-deactivated-gate',
                total, mismatches, skipped_no_client, skipped_deactivated_gate)
            last_report = time.monotonic()

    elapsed = time.monotonic() - start
    log.info(
        '[keto-verify-A] DONE: %d grants checked in %.1fs, %d mismatches, %d skipped-no-client, %d skipped-deactivated-gate.',
        total, elapsed, mismatches, skipped_no_client, skipped_deactivated_gate)
    return 0 if mismatches == 0 else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
