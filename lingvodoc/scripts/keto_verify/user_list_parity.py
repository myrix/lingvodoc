"""Procedure D — user-level list parity.

For each sampled user: list_permissions_of_user_keto (Keto tuples with
subject_id=User:<id>) vs legacy ORM walk of user_to_group_association
× Group × BaseGroup. Assert same {namespace → object → [relations]}
structure.

Smaller sample than C (users << objects); covers the "all my permissions"
UX path (admin user lookup, user profile permission view).

Usage:
    python -m lingvodoc.scripts.keto_verify.user_list_parity \\
        <config.ini> [--samples N] [--seed S]
"""

import argparse
import logging
import random
import sys
import time
from collections import defaultdict

import pyramid.paster as paster


def main():
    parser = argparse.ArgumentParser(
        description='Per-user list parity: Keto vs legacy ORM match for a user\'s full permission set.')
    parser.add_argument('config_path', help='Path to .ini config file.')
    parser.add_argument('--samples', type=int, default=50,
                        help='Number of users to sample (default: 50).')
    parser.add_argument('--seed', type=int, default=42)
    args = parser.parse_args()

    pyramid_env = paster.bootstrap(args.config_path)
    paster.setup_logging(args.config_path)
    log = logging.getLogger('keto-verify-D')
    random.seed(args.seed)

    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc import keto_client
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.models import (
        DBSession,
        User,
    )
    # Chunk 9.5 — opt out of poison_log: this procedure LEGITIMATELY reads
    # legacy tables as the SQL-side of parity check. No-op if poison_log
    # is not installed.
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.scripts import poison_log
    poison_log.disable()

    # Sample users (must be active).
    users = [uid for (uid,) in
             DBSession.query(User.id).filter(User.is_active == True).all()]
    random.shuffle(users)
    users = users[:args.samples]
    log.info('[keto-verify-D] sampling %d users', len(users))

    def list_direct_for_user(user_id):
        """Legacy ORM: {namespace: {object_str: [action, ...]}} for user_id."""
        result = defaultdict(lambda: defaultdict(set))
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
                obj = '__all__'
            elif cid is not None and oid is not None:
                obj = f"{cid}_{oid}"
            elif oid is not None:
                obj = str(oid)
            else:
                continue
            result[subj][obj].add(action)

        # Per decision 2026-04-26 (rationale.md "Org-membership: revert
        # to SQL"), `user_to_organization_association` is NOT mirrored to
        # Keto. Excluded from this parity walk so SQL-side count matches
        # Keto-side count for the post-revert equivalence. Sites that need
        # org membership use organization.users (SQL) directly.

        return {ns: {obj: sorted(a) for obj, a in objs.items()} for ns, objs in result.items()}

    def list_keto_for_user(user_id):
        """Keto /relation-tuples: {namespace: {object: [relation, ...]}} for subject_id=User:<id>."""
        keto_client._init()
        result = defaultdict(lambda: defaultdict(set))
        page_token = ''
        while True:
            resp = keto_client._rel_api_read.get_relationships(
                subject_id=f'User:{user_id}', page_size=500, page_token=page_token)
            for t in (resp.relation_tuples or []):
                result[t.namespace][t.object].add(t.relation)
            page_token = resp.next_page_token or ''
            if not page_token:
                break
        return {ns: {obj: sorted(a) for obj, a in objs.items()} for ns, objs in result.items()}

    divergences = 0
    checked = 0
    start = time.monotonic()
    last_report = start

    for user_id in users:
        checked += 1
        direct = list_direct_for_user(user_id)
        keto = list_keto_for_user(user_id)
        if direct != keto:
            divergences += 1
            if divergences <= 5:
                # Summarize diff per-namespace to keep log readable.
                all_ns = set(direct.keys()) | set(keto.keys())
                diffs = []
                for ns in sorted(all_ns):
                    d = direct.get(ns, {})
                    k = keto.get(ns, {})
                    if d != k:
                        diffs.append(f"ns={ns} direct_count={len(d)} keto_count={len(k)}")
                log.error(
                    '[keto-verify-D] DIVERGENCE user_id=%s  %s',
                    user_id, '; '.join(diffs) if diffs else 'diff found')
        if time.monotonic() - last_report >= 2.0:
            log.info('[keto-verify-D] progress: %d users checked, %d divergences', checked, divergences)
            last_report = time.monotonic()

    elapsed = time.monotonic() - start
    log.info(
        '[keto-verify-D] DONE: %d users in %.1fs, %d divergences',
        checked, elapsed, divergences)
    return 0 if divergences == 0 else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
