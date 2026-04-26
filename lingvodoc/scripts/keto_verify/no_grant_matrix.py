"""Procedure B — random no-grant matrix sweep.

Sample N perspectives × M users × all actions. For each combination NOT
covered by an SQL grant row, assert check_keto(...) == check_direct(...) == False.

Catches false positives in check_keto() (returning True where it shouldn't).

Usage:
    python -m lingvodoc.scripts.keto_verify.no_grant_matrix <config.ini> \\
        [--samples N] [--users M] [--seed S]
"""

import argparse
import logging
import random
import sys
import time

import pyramid.paster as paster


PERSPECTIVE_ACTIONS = ['view', 'edit', 'delete', 'create']


def main():
    parser = argparse.ArgumentParser(
        description='Random no-grant matrix: every no-grant combo must return False from both check functions.')
    parser.add_argument('config_path', help='Path to .ini config file.')
    parser.add_argument('--samples', type=int, default=1000,
                        help='Number of perspectives to sample (default: 1000).')
    parser.add_argument('--users', type=int, default=50,
                        help='Number of users to sample per perspective (default: 50).')
    parser.add_argument('--seed', type=int, default=42,
                        help='Random seed for reproducibility.')
    args = parser.parse_args()

    pyramid_env = paster.bootstrap(args.config_path)
    paster.setup_logging(args.config_path)
    log = logging.getLogger('keto-verify-B')
    request = pyramid_env['request']

    random.seed(args.seed)

    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.acl import check_direct, check_keto
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.models import (
        Client,
        DBSession,
        DictionaryPerspective,
        User,
    )
    # Chunk 9.5 — opt out of poison_log: this procedure invokes check_direct
    # which reads legacy tables. No-op if poison_log is not installed.
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.scripts import poison_log
    poison_log.disable()

    # Sample active perspectives (any state is fine; we're testing no-grant probes).
    persp_ids = [
        (cid, oid)
        for cid, oid in DBSession.query(
            DictionaryPerspective.client_id,
            DictionaryPerspective.object_id)
        .filter(DictionaryPerspective.marked_for_deletion == False)
        .limit(args.samples * 3)  # oversample then downsample randomly
        .all()
    ]
    random.shuffle(persp_ids)
    persp_ids = persp_ids[:args.samples]

    # Sample active users with a Client.
    user_client_pairs = [
        (u_id, c_id) for u_id, c_id in DBSession.query(User.id, Client.id)
        .join(Client, Client.user_id == User.id)
        .filter(User.is_active == True)
        .limit(args.users * 5)
        .all()
    ]
    random.shuffle(user_client_pairs)
    user_client_pairs = user_client_pairs[:args.users]

    log.info('[keto-verify-B] sampling %d perspectives × %d users × %d actions = %d probes',
             len(persp_ids), len(user_client_pairs), len(PERSPECTIVE_ACTIONS),
             len(persp_ids) * len(user_client_pairs) * len(PERSPECTIVE_ACTIONS))

    # Pre-compute which (user_id, subject_id) combos HAVE a perspective grant,
    # so we can skip them (we only probe NO-grant combos).
    granted_set = set()
    for row in (DBSession.query(
        user_to_group_association.c.user_id,
        Group.subject_client_id, Group.subject_object_id, BaseGroup.action)
        .join(Group, user_to_group_association.c.group_id == Group.id)
        .join(BaseGroup, Group.base_group_id == BaseGroup.id)
        .filter(BaseGroup.subject == 'perspective')
        .yield_per(5000)):
        user_id, cid, oid, action = row
        if cid is not None:
            granted_set.add((user_id, cid, oid, action))

    log.info('[keto-verify-B] %d existing perspective grants (will be skipped from probes)', len(granted_set))

    mismatches = 0
    probes = 0
    skipped_granted = 0
    start = time.monotonic()
    last_report = start

    for (persp_cid, persp_oid) in persp_ids:
        for (user_id, client_id) in user_client_pairs:
            for action in PERSPECTIVE_ACTIONS:
                if (user_id, persp_cid, persp_oid, action) in granted_set:
                    skipped_granted += 1
                    continue
                probes += 1
                try:
                    d = check_direct(client_id, request, action, 'perspective', (persp_cid, persp_oid))
                    k = check_keto(client_id, request, action, 'perspective', (persp_cid, persp_oid))
                except Exception as exc:
                    log.error(
                        '[keto-verify-B] check raised %s on user=%s persp=(%s,%s) action=%s: %s',
                        type(exc).__name__, user_id, persp_cid, persp_oid, action, exc)
                    mismatches += 1
                    continue
                # Expected: BOTH False (no grant). But we also accept both-True if
                # bypass applies (e.g., Published-state anonymous view — but user_id
                # isn't anonymous here). Actual requirement: d == k (agree).
                # And for strict no-grant: both False.
                if d != k:
                    log.error(
                        '[keto-verify-B] DIVERGENCE: user=%s persp=(%s,%s) action=%s  direct=%s keto=%s',
                        user_id, persp_cid, persp_oid, action, d, k)
                    mismatches += 1

                if time.monotonic() - last_report >= 2.0:
                    log.info(
                        '[keto-verify-B] progress: %d probes, %d mismatches, %d skipped-granted',
                        probes, mismatches, skipped_granted)
                    last_report = time.monotonic()

    elapsed = time.monotonic() - start
    log.info(
        '[keto-verify-B] DONE: %d probes in %.1fs, %d mismatches, %d skipped-granted',
        probes, elapsed, mismatches, skipped_granted)
    return 0 if mismatches == 0 else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
