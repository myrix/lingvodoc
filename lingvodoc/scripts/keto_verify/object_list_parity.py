"""Procedure C — object-level list-parity sweep.

For each sampled object: list_keto(namespace, object) returns relation
tuples via Keto's /relation-tuples; list_direct(namespace, object) walks
the legacy ORM (Group filter by subject + users). Assert the two
produce the same {subject_id → [relations]} mapping.

Subsumes per-tuple check-parity on the sampled objects. Cross-verifies
Keto's list API against its check API via overlap with procedure A.

Catches: missed enumeration rewrites (Chunk 9.3), Keto cache incoherence
between check and list, asymmetric drift in our helpers.

Usage:
    python -m lingvodoc.scripts.keto_verify.object_list_parity \\
        <config.ini> [--samples N] [--seed S] [--namespaces NS,NS,...]
"""

import argparse
import logging
import random
import sys
import time
from collections import defaultdict

import pyramid.paster as paster


# Namespaces whose subject_ids are compound (cid, oid). Everything else
# (organization, edit_user) uses single-int. See plan.md Chunk 1.
COMPOUND_NAMESPACES = [
    'dictionary', 'perspective',
    'dictionary_role', 'perspective_role',
    'dictionary_status', 'perspective_status',
    'approve_entities', 'lexical_entries_and_entities',
    'language', 'translations', 'translation_string',
    'grant', 'merge', 'edit_user',
]


def main():
    parser = argparse.ArgumentParser(
        description='Object-level list parity: Keto vs legacy-ORM enumeration match per object.')
    parser.add_argument('config_path', help='Path to .ini config file.')
    parser.add_argument('--samples', type=int, default=500,
                        help='Number of objects to sample across namespaces (default: 500).')
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--namespaces', default=None,
                        help='Comma-separated subset (default: all compound namespaces).')
    args = parser.parse_args()

    pyramid_env = paster.bootstrap(args.config_path)
    paster.setup_logging(args.config_path)
    log = logging.getLogger('keto-verify-C')
    random.seed(args.seed)

    from lingvodoc import keto_client
    from lingvodoc.models import BaseGroup, DBSession, Group, user_to_group_association
    # Chunk 9.5 — opt out of poison_log: this procedure LEGITIMATELY reads
    # legacy tables as the SQL-side of parity check. No-op if poison_log
    # is not installed.
    from lingvodoc.scripts import poison_log
    poison_log.disable()

    namespaces = args.namespaces.split(',') if args.namespaces else COMPOUND_NAMESPACES
    samples_per_ns = max(1, args.samples // len(namespaces))

    log.info('[keto-verify-C] sampling %d namespaces × %d objects each', len(namespaces), samples_per_ns)

    def list_direct(namespace, cid, oid):
        """Legacy ORM: {user_id: [action, ...]} for this namespace + subject."""
        result = defaultdict(set)
        rows = (
            DBSession.query(user_to_group_association.c.user_id, BaseGroup.action)
            .join(Group, user_to_group_association.c.group_id == Group.id)
            .join(BaseGroup, Group.base_group_id == BaseGroup.id)
            .filter(BaseGroup.subject == namespace,
                    Group.subject_client_id == cid,
                    Group.subject_object_id == oid)
            .all())
        for user_id, action in rows:
            result[user_id].add(action)
        return {uid: sorted(v) for uid, v in result.items()}

    def list_keto(namespace, obj_str):
        """Keto /relation-tuples: {user_id: [action, ...]} for this namespace + object."""
        keto_client._init()
        result = defaultdict(set)
        page_token = ''
        while True:
            resp = keto_client._rel_api_read.get_relationships(
                namespace=namespace, object=obj_str, page_size=500, page_token=page_token)
            for t in (resp.relation_tuples or []):
                # Subject format is "User:<id>"
                if not t.subject_id or not t.subject_id.startswith('User:'):
                    continue
                uid = int(t.subject_id[5:])
                result[uid].add(t.relation)
            page_token = resp.next_page_token or ''
            if not page_token:
                break
        return {uid: sorted(v) for uid, v in result.items()}

    overall_divergences = 0
    overall_checked = 0
    per_ns = {}
    start = time.monotonic()
    last_report = start

    for ns in namespaces:
        # Sample objects with existing grants in this namespace.
        sample_rows = (
            DBSession.query(Group.subject_client_id, Group.subject_object_id)
            .join(BaseGroup, Group.base_group_id == BaseGroup.id)
            .filter(BaseGroup.subject == ns,
                    Group.subject_override == False,
                    Group.subject_client_id != None)
            .distinct()
            .limit(samples_per_ns * 3)
            .all())
        sample_rows = list(sample_rows)
        random.shuffle(sample_rows)
        sample_rows = sample_rows[:samples_per_ns]

        ns_div = 0
        for cid, oid in sample_rows:
            direct = list_direct(ns, cid, oid)
            obj_str = f"{cid}_{oid}"
            keto = list_keto(ns, obj_str)
            overall_checked += 1
            if direct != keto:
                ns_div += 1
                overall_divergences += 1
                if ns_div <= 3:  # rate-limit per-namespace error logs
                    log.error(
                        '[keto-verify-C] DIVERGENCE %s:%s  direct=%s keto=%s',
                        ns, obj_str, direct, keto)
            if time.monotonic() - last_report >= 2.0:
                log.info('[keto-verify-C] progress: %d objects checked, %d divergences',
                         overall_checked, overall_divergences)
                last_report = time.monotonic()

        per_ns[ns] = {'sampled': len(sample_rows), 'divergences': ns_div}
        log.info('[keto-verify-C] [%s] %d sampled, %d divergences', ns, len(sample_rows), ns_div)

    elapsed = time.monotonic() - start
    log.info(
        '[keto-verify-C] DONE: %d objects in %.1fs, %d divergences overall',
        overall_checked, elapsed, overall_divergences)
    return 0 if overall_divergences == 0 else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
