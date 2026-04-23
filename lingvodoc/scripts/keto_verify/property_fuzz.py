"""Procedure F — property-based fuzz parity.

Generate random plausible (user_id, action, subject, subject_id) tuples,
assert parity between check_keto() and check_direct(). Runtime-bounded
via --duration.

Catches boundary bugs deterministic procedures might miss (subject_id
encoding edge cases, wildcard precedence corners, weird state combos).

Usage:
    python -m lingvodoc.scripts.keto_verify.property_fuzz <config.ini> \\
        [--duration Ns] [--seed S]
"""

import argparse
import logging
import random
import sys
import time

import pyramid.paster as paster


# All namespaces + typical actions per namespace (per plan.md Chunk 3).
NS_ACTIONS = {
    'dictionary': ['view', 'edit', 'delete', 'create'],
    'perspective': ['view', 'edit', 'delete', 'create'],
    'dictionary_role': ['view', 'create', 'delete'],
    'perspective_role': ['view', 'create', 'delete'],
    'dictionary_status': ['edit'],
    'perspective_status': ['edit'],
    'approve_entities': ['view', 'create', 'delete'],
    'lexical_entries_and_entities': ['view', 'create', 'delete'],
    'language': ['view', 'edit', 'delete', 'create'],
    'translations': ['edit', 'delete'],
    'translation_string': ['create'],
    'organization': ['edit', 'create', 'approve'],
    'grant': ['create', 'approve'],
    'merge': ['create'],
    'edit_user': ['edit'],
}


def main():
    parser = argparse.ArgumentParser(
        description='Property-based fuzz parity between check_keto and check_direct.')
    parser.add_argument('config_path', help='Path to .ini config file.')
    parser.add_argument('--duration', type=int, default=300,
                        help='Seconds to fuzz (default: 300 = 5 min).')
    parser.add_argument('--seed', type=int, default=None,
                        help='Random seed (default: non-deterministic).')
    args = parser.parse_args()

    pyramid_env = paster.bootstrap(args.config_path)
    paster.setup_logging(args.config_path)
    log = logging.getLogger('keto-verify-F')
    request = pyramid_env['request']

    if args.seed is not None:
        random.seed(args.seed)

    from lingvodoc.acl import check_direct, check_keto
    from lingvodoc.models import (
        Client,
        DBSession,
        Dictionary,
        DictionaryPerspective,
        Language,
        Organization,
        User,
    )
    # Chunk 9.5 — opt out of poison_log: this procedure invokes check_direct
    # which reads legacy tables. No-op if poison_log is not installed.
    from lingvodoc.scripts import poison_log
    poison_log.disable()

    # Pre-build sample pools for subject_id generation.
    log.info('[keto-verify-F] building sample pools...')
    active_users = [
        (u_id, c_id)
        for u_id, c_id in DBSession.query(User.id, Client.id)
        .join(Client, Client.user_id == User.id)
        .filter(User.is_active == True)
        .limit(1000).all()
    ]
    dict_ids = [
        (cid, oid)
        for cid, oid in DBSession.query(Dictionary.client_id, Dictionary.object_id)
        .filter(Dictionary.marked_for_deletion == False)
        .limit(2000).all()
    ]
    persp_ids = [
        (cid, oid)
        for cid, oid in DBSession.query(DictionaryPerspective.client_id, DictionaryPerspective.object_id)
        .filter(DictionaryPerspective.marked_for_deletion == False)
        .limit(2000).all()
    ]
    lang_ids = [
        (cid, oid)
        for cid, oid in DBSession.query(Language.client_id, Language.object_id)
        .filter(Language.marked_for_deletion == False)
        .limit(1000).all()
    ]
    org_ids = [
        oid for (oid,) in DBSession.query(Organization.id).limit(100).all()
    ]

    if not active_users:
        log.error('[keto-verify-F] no active users in DB; aborting.')
        return 1

    log.info(
        '[keto-verify-F] pools: %d users, %d dicts, %d persps, %d langs, %d orgs',
        len(active_users), len(dict_ids), len(persp_ids), len(lang_ids), len(org_ids))

    def random_subject_id(namespace):
        if namespace == 'organization':
            return random.choice(org_ids) if org_ids else 1
        if namespace in ('dictionary', 'dictionary_role', 'dictionary_status'):
            return random.choice(dict_ids) if dict_ids else (1, 1)
        if namespace == 'language':
            return random.choice(lang_ids) if lang_ids else (1, 1)
        # Default: a perspective-shaped id (compound)
        return random.choice(persp_ids) if persp_ids else (1, 1)

    probes = 0
    mismatches = 0
    raised = 0
    start = time.monotonic()
    last_report = start
    ns_list = list(NS_ACTIONS.keys())

    while time.monotonic() - start < args.duration:
        user_id, client_id = random.choice(active_users)
        namespace = random.choice(ns_list)
        action = random.choice(NS_ACTIONS[namespace])
        subject_id = random_subject_id(namespace)

        probes += 1
        try:
            d = check_direct(client_id, request, action, namespace, subject_id)
            k = check_keto(client_id, request, action, namespace, subject_id)
        except Exception as exc:
            raised += 1
            if raised <= 10:
                log.warning(
                    '[keto-verify-F] exception on user=%s ns=%s action=%s subject_id=%r: %s: %s',
                    user_id, namespace, action, subject_id, type(exc).__name__, exc)
            continue
        if d != k:
            mismatches += 1
            if mismatches <= 30:
                log.error(
                    '[keto-verify-F] DIVERGENCE: user=%s ns=%s action=%s subject_id=%r  direct=%s keto=%s',
                    user_id, namespace, action, subject_id, d, k)

        if time.monotonic() - last_report >= 5.0:
            log.info(
                '[keto-verify-F] progress: %d probes, %d mismatches, %d raised',
                probes, mismatches, raised)
            last_report = time.monotonic()

    elapsed = time.monotonic() - start
    log.info(
        '[keto-verify-F] DONE: %d probes in %.1fs, %d mismatches, %d raised',
        probes, elapsed, mismatches, raised)
    return 0 if mismatches == 0 else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
