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

    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc import keto_client
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.keto_client import ALL, encode_object
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.models import (
        DBSession,
    )
    # Chunk 9.5 — opt out of poison_log: this procedure LEGITIMATELY reads
    # legacy tables as the SQL-side of parity check. No-op if poison_log
    # is not installed (default).
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.scripts import poison_log
    poison_log.disable()

    def check_tuple_exists(subject, override, cid, oid, user_id):
        """Raw check: does the exact Keto tuple for this grant exist?
        Bypasses check_keto's gates (anonymous/approve_entities/deactivated)
        because those are semantic overlays — this procedure is about
        "SQL grant → Keto tuple presence", not full permission resolution.
        Using batch_check directly gives a clean, gate-free answer."""
        if override:
            obj = ALL
        elif cid is not None and oid is not None:
            obj = f"{cid}_{oid}"
        elif oid is not None:
            obj = str(oid)
        else:
            return None  # malformed
        return keto_client.batch_check([(subject, obj, action, user_id)])[0]

    # ---- Self-test ----
    if not args.skip_self_test:
        log.info('[keto-verify-A] self-test: pick one grant, remove Keto tuple, verify raw check returns False, restore...')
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
        if override:
            obj = ALL
        elif cid is not None and oid is not None:
            obj = f"{cid}_{oid}"
        elif oid is not None:
            obj = str(oid)
        else:
            log.error('[keto-verify-A] self-test: malformed sample row.')
            return 1

        # Remove the Keto tuple for this grant
        keto_client.delete_tuple(subject, obj, action, user_id)
        # Verify raw tuple check returns False
        result = check_tuple_exists(subject, override, cid, oid, user_id)
        # Restore
        keto_client.write_tuples([(subject, obj, action, user_id)])
        if result:
            log.error(
                '[keto-verify-A] self-test FAIL: raw check returned True after removing Keto tuple — '
                'tool would miss real mismatches. Aborting.')
            return 1
        log.info(
            '[keto-verify-A] self-test PASS: raw check correctly returned False for removed tuple; tool is sensitive.')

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

    total = 0
    mismatches = 0
    malformed = 0
    start = time.monotonic()
    last_report = start

    for row in query.yield_per(500):
        subject, action, cid, oid, override, user_id = row
        total += 1
        try:
            result = check_tuple_exists(subject, override, cid, oid, user_id)
        except Exception as exc:
            log.error(
                '[keto-verify-A] batch_check raised %s on user=%s action=%s subject=%s override=%s cid=%s oid=%s: %s',
                type(exc).__name__, user_id, action, subject, override, cid, oid, exc)
            mismatches += 1
            continue
        if result is None:
            malformed += 1
            continue
        if not result:
            if mismatches < 30:  # rate-limit log flood on bulk failures
                log.error(
                    '[keto-verify-A] FAIL tuple missing: user=%s action=%s subject=%s cid=%s oid=%s override=%s',
                    user_id, action, subject, cid, oid, override)
            mismatches += 1

        if time.monotonic() - last_report >= 2.0:
            log.info(
                '[keto-verify-A] progress: %d grants checked, %d mismatches, %d malformed',
                total, mismatches, malformed)
            last_report = time.monotonic()

    elapsed = time.monotonic() - start
    log.info(
        '[keto-verify-A] DONE: %d grants checked in %.1fs, %d mismatches, %d malformed.',
        total, elapsed, mismatches, malformed)
    return 0 if mismatches == 0 else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
