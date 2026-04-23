"""
One-shot migration of lingvodoc's SQL permission data into Ory Keto.

Reads BaseGroup × Group × user_to_group_association (and
user_to_organization_association) from the main DB and populates Keto
with the equivalent relation tuples per plan.md Chunk 1's encoding.

Run once per environment as part of the cutover from the old permission
system to check_keto(). Re-running on a non-empty Keto requires --reset
(destructive).

Invocation:
    python -m lingvodoc.scripts.migrate_to_keto <config.ini> [flags]

Flags:
    --reset         Wipe tuples in target namespaces before inserting.
                    Required for any re-run on a non-empty Keto.
    --dry-run       Read + count only, no writes to Keto.
    --batch-size N  Tuples per keto_client.write_tuples() call. Default 1000.

See plans/2026_04_14_keto_permissions/plan.md Chunk 6 and rationale.md
for the full design. Key design constraints:

  - Keto inserts are NOT idempotent: every insert generates a fresh UUID
    shard_id, so re-running naively multiplies tuples. Hence --reset.
  - Default (no --reset) aborts if target namespaces are non-empty, as
    defense-in-depth against accidental re-runs on production.
  - Verification pass at end compares SQL row counts vs Keto tuple counts
    per namespace; non-zero exit on mismatch.
"""

# Standard library imports.

import argparse
import logging
import sys
import time

# External imports.

import pyramid.paster as paster
from sqlalchemy import literal

# Project imports (after bootstrap so keto_client's .ini-based configure
# hook has run). Exception: ALL is a module constant (the wildcard sentinel
# string), no side-effects on import — pulled up so encode_object below
# can use it instead of duplicating the literal '__all__'.
from lingvodoc.keto_client import ALL

# These target namespaces have tuples migrated from SQL.
# `User` namespace itself never appears as the Keto "namespace" field —
# user_id values become `User:<id>` subject-strings. organization_to_group
# mapping is intentionally skipped (0 rows in source DB; see plan.md Chunk 3
# future-use comment if org-mediated grants are ever re-enabled).
TARGET_NAMESPACES = [
    'approve_entities',
    'dictionary',
    'dictionary_role',
    'dictionary_status',
    'edit_user',
    'grant',
    'language',
    'lexical_entries_and_entities',
    'merge',
    'organization',
    'perspective',
    'perspective_role',
    'perspective_status',
    'translation_string',
    'translations',
]


def encode_object(subject_client_id, subject_object_id, subject_override):
    """
    Encode a Group row's subject columns into a Keto object string per
    plan.md Chunk 1. Raises on malformed input (forces explicit fix; no
    silent skip).
    """
    if subject_override:
        return ALL
    if subject_client_id is not None and subject_object_id is not None:
        return f'{subject_client_id}_{subject_object_id}'
    if subject_client_id is None and subject_object_id is not None:
        # Single-int case — organization only, per data audit.
        return str(subject_object_id)
    raise ValueError(
        f'malformed group row: client_id={subject_client_id} '
        f'object_id={subject_object_id} override={subject_override}')


def main():
    parser = argparse.ArgumentParser(
        description='Migrate lingvodoc SQL permissions into Ory Keto.')
    parser.add_argument('config_path', help='Path to .ini config file.')
    parser.add_argument(
        '--reset', action='store_true',
        help='Wipe target namespaces before inserting. Required for re-run.')
    parser.add_argument(
        '--dry-run', action='store_true',
        help='Read + count only. No writes to Keto.')
    parser.add_argument(
        '--batch-size', type=int, default=1000,
        help='Tuples per keto_client.write_tuples() call (default: 1000).')
    args = parser.parse_args()

    # Bootstrap Pyramid — reads .ini, configures DBSession, and runs the
    # [keto] section hook in lingvodoc.__init__ that configures keto_client.
    paster.bootstrap(args.config_path)
    paster.setup_logging(args.config_path)

    log = logging.getLogger('migrate_to_keto')

    from lingvodoc import keto_client
    from lingvodoc.models import (
        BaseGroup,
        DBSession,
        Group,
        user_to_group_association,
        user_to_organization_association,
    )
    # Chunk 9.5 — this script LEGITIMATELY reads legacy permission tables
    # as the migration source. Opt out of poison_log so its expected
    # accesses don't drown the signal from real unmigrated readers when
    # log_legacy_table_access is enabled in the running ini. No-op if
    # poison_log is not installed (default).
    from lingvodoc.scripts import poison_log
    poison_log.disable()

    # -------- Pre-flight: check / clear existing Keto state --------

    if not args.dry_run:
        if args.reset:
            log.info(f'--reset: wiping {len(TARGET_NAMESPACES)} target namespaces...')
            for ns in TARGET_NAMESPACES:
                keto_client.delete_tuples_by_namespace(ns)
            log.info('reset complete')
        else:
            # Defense-in-depth: abort if any target namespace is non-empty.
            # Counts via batch_check won't work for this; use a raw GET.
            for ns in TARGET_NAMESPACES:
                if keto_namespace_has_tuples(keto_client, ns):
                    sys.exit(
                        f'namespace {ns!r} is non-empty and --reset was not '
                        f'given; aborting to avoid duplicate-multiplication '
                        f'(Keto inserts are not idempotent).')

    # -------- Main migration: groups × user_to_group --------

    # Query all (subject, action, encoded-object, user_id) tuples from SQL.
    query = (
        DBSession
        .query(
            BaseGroup.subject,
            BaseGroup.action,
            Group.subject_client_id,
            Group.subject_object_id,
            Group.subject_override,
            user_to_group_association.c.user_id)
        .select_from(BaseGroup)
        .join(Group, Group.base_group_id == BaseGroup.id)
        .join(user_to_group_association,
              user_to_group_association.c.group_id == Group.id))

    log.info('scanning user_to_group grants...')
    per_ns_count = {ns: 0 for ns in TARGET_NAMESPACES}
    batch = []
    total = 0
    last_report = time.monotonic()
    for subject, action, cid, oid, override, uid in query.yield_per(2000):
        try:
            obj = encode_object(cid, oid, override)
        except ValueError as e:
            sys.exit(f'data error: {e}')
        batch.append((subject, obj, action, uid))
        per_ns_count[subject] = per_ns_count.get(subject, 0) + 1
        if len(batch) >= args.batch_size:
            flush(batch, keto_client, args.dry_run)
            total += len(batch)
            batch.clear()
        if time.monotonic() - last_report >= 0.5:
            log.info(f'  migrated {total} tuples so far')
            last_report = time.monotonic()
    if batch:
        flush(batch, keto_client, args.dry_run)
        total += len(batch)

    log.info(f'user_to_group grants done: {total} tuples')

    # -------- Organization membership: user_to_organization --------

    org_query = (
        DBSession
        .query(
            user_to_organization_association.c.organization_id,
            user_to_organization_association.c.user_id))

    org_batch = []
    for org_id, user_id in org_query:
        org_batch.append(('organization', str(org_id), 'members', user_id))
    if org_batch:
        flush(org_batch, keto_client, args.dry_run)
        log.info(f'user_to_organization grants: {len(org_batch)} tuples (organization#members)')
    else:
        log.info('user_to_organization: 0 rows')

    # -------- Verification --------

    if args.dry_run:
        log.info('--- dry-run summary ---')
        for ns, n in sorted(per_ns_count.items()):
            log.info(f'  {ns}: {n}')
        log.info(f'  (org membership: {len(org_batch)})')
        return 0

    log.info('verifying tuple counts per namespace...')
    mismatches = []
    for ns, sql_count in per_ns_count.items():
        keto_count = keto_namespace_tuple_count(keto_client, ns)
        # For 'organization' namespace add the org-membership tuples we wrote.
        expected = sql_count + (len(org_batch) if ns == 'organization' else 0)
        if keto_count != expected:
            mismatches.append((ns, expected, keto_count))
            log.error(f'  {ns}: SQL expects {expected}, Keto has {keto_count}')
        else:
            log.info(f'  {ns}: {expected} (match)')
    if mismatches:
        sys.exit(f'{len(mismatches)} namespace(s) failed count verification; see above.')

    log.info('migration complete, all namespaces verified.')
    return 0


def flush(batch, keto_client, dry_run):
    if not dry_run:
        keto_client.write_tuples(batch)


def keto_namespace_has_tuples(keto_client, namespace):
    """True if the namespace has at least one tuple."""
    keto_client._init()
    resp = keto_client._rel_api_read.get_relationships(
        namespace=namespace, page_size=1)
    return bool(resp.relation_tuples)


def keto_namespace_tuple_count(keto_client, namespace):
    """Page through all tuples in a namespace, return count. Used in
    post-migration verification only — not efficient for production but
    fine for the ~440k-tuple one-shot migration."""
    keto_client._init()
    count = 0
    page_token = ''
    while True:
        resp = keto_client._rel_api_read.get_relationships(
            namespace=namespace,
            page_size=500,
            page_token=page_token)
        count += len(resp.relation_tuples)
        page_token = resp.next_page_token or ''
        if not page_token:
            break
    return count


if __name__ == '__main__':
    sys.exit(main() or 0)
