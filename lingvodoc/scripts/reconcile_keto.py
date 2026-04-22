"""Reconciliation script — drop orphan Keto tuples whose object_id refers
to a non-existent main-DB row.

Implements Chunk 11 of plans/2026_04_14_keto_permissions/.

Usage:
    python -m lingvodoc.scripts.reconcile_keto <config.ini> [--dry-run]
                                                            [--namespaces NS,NS,...]

Behavior:
- For each target namespace:
    - Walk all relation tuples via Keto's `/relation-tuples` (paginated).
    - For each tuple:
        * Skip `object == "__all__"` (wildcard tuples have no concrete
          object_id; they map 1:1 to existing basegroups, which are static).
        * Parse `object` per Chunk 1 encoding:
            "123_4" → (client_id=123, object_id=4)
            "5"     → single-int (organization, edit_user, ...)
        * Query main DB: does the corresponding row exist?
        * If row missing → delete the tuple (or count it for --dry-run).
- Per-namespace summary: walked, kept, dropped, parse-errors.
- Non-zero exit if any namespace has parse errors (forces explicit fix).

Hard-divorce policy (per plan.md "Locked-in decisions"):
- This script DROPS orphans only. It does NOT insert missing tuples.
- SQL is no longer the source-of-truth for permissions post-cutover; we
  do not trust it to materialise Keto state.

Operational use:
- Daily cron after backup. Alert if drops > N% (suggests upstream leak).
- Step 5 of Chunk 12's restore runbook (drop snapshot-offset orphans).
- Ad-hoc when permission anomalies are reported, to see if Keto has
  stale state.
"""

import argparse
import logging
import sys
import time

import pyramid.paster as paster

# Project imports happen after bootstrap (so keto_client's [keto] hook
# in lingvodoc/__init__.py has run).


# ---------------------------------------------------------------------
# Namespace inventory + per-namespace main-DB existence check
# ---------------------------------------------------------------------

# Same list as scripts/migrate_to_keto.py TARGET_NAMESPACES.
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

# Per-namespace: LIST of main-DB model classes that a tuple's (cid, oid)
# might reference. A tuple is KEPT if its (cid, oid) exists in ANY of the
# listed models; dropped as orphan only if none match.
#
# Multi-model mapping is necessary because some namespaces have grants
# targeting multiple resource types in practice:
# - 'merge': actually targets Dictionary (not DictionaryPerspective as
#   one might guess from the merge operation shape; merge grants in the
#   source data all reference dictionary rows).
# - 'perspective': some grants target Dictionary (6479 groups), others
#   target DictionaryPerspective (17706 groups).
# - 'translations': split between TranslationGist (15110) and
#   TranslationAtom (26013).
#
# Audit command to re-derive these mappings:
#   psql -d lingvodoc -tAc "
#     SELECT bg.subject,
#       SUM(CASE WHEN EXISTS (SELECT 1 FROM <TABLE> WHERE client_id=g.subject_client_id AND object_id=g.subject_object_id) THEN 1 ELSE 0 END) AS in_<TABLE>,
#       ...
#     FROM \"group\" g JOIN basegroup bg ON g.base_group_id=bg.id
#     WHERE g.subject_client_id IS NOT NULL
#     GROUP BY bg.subject;"
NS_TO_MODELS = {
    'dictionary':                   ['Dictionary'],
    'dictionary_role':              ['Dictionary'],
    'dictionary_status':            ['Dictionary'],
    'merge':                        ['Dictionary'],
    'perspective':                  ['DictionaryPerspective', 'Dictionary'],
    'perspective_role':             ['DictionaryPerspective'],
    'perspective_status':           ['DictionaryPerspective'],
    'approve_entities':             ['DictionaryPerspective'],
    'lexical_entries_and_entities': ['DictionaryPerspective'],
    'language':                     ['Language'],
    'translations':                 ['TranslationGist', 'TranslationAtom'],
    'translation_string':           ['TranslationAtom'],
    'edit_user':                    ['User'],
    'grant':                        ['Grant'],
    'organization':                 ['Organization'],
}


def parse_object(s):
    """Parse Keto object string per plan.md Chunk 1.

    Returns:
        ('compound', cid, oid) for "123_4"
        ('single',  None, oid) for "5"
        ('wildcard', None, None) for "__all__"
        ValueError on malformed input.
    """
    if s == '__all__':
        return ('wildcard', None, None)
    if '_' in s:
        parts = s.split('_')
        if len(parts) != 2:
            raise ValueError(f'unexpected object_id shape: {s!r}')
        return ('compound', int(parts[0]), int(parts[1]))
    # Single-int form
    return ('single', None, int(s))


def main_db_row_exists(model_names, parsed, DBSession, models_module):
    """True iff the main-DB row identified by `parsed` exists in ANY of
    the listed model classes. Multi-model namespaces (merge, perspective,
    translations) need this because their grants target different
    resource types in the source data — dropping based on a single model
    would lose legitimate tuples."""
    kind, cid, oid = parsed
    if kind == 'wildcard':
        # Caller should have filtered wildcards before reaching here.
        return True
    for model_name in model_names:
        Model = getattr(models_module, model_name)
        if kind == 'compound':
            if DBSession.query(Model).filter_by(
                    client_id=cid, object_id=oid).first() is not None:
                return True
        elif kind == 'single':
            if DBSession.query(Model).filter_by(id=oid).first() is not None:
                return True
        else:
            raise ValueError(f'unknown parsed kind: {kind}')
    return False


# ---------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser(
        description='Reconcile Keto tuples against main DB; drop orphans only.')
    parser.add_argument('config_path', help='Path to .ini config file.')
    parser.add_argument(
        '--dry-run', action='store_true',
        help='Walk + identify + count orphans; do not delete.')
    parser.add_argument(
        '--namespaces', default=None,
        help='Comma-separated subset of target namespaces (default: all).')
    parser.add_argument(
        '--page-size', type=int, default=1000,
        help='Keto get_relationships page_size (default: 1000).')
    args = parser.parse_args()

    paster.bootstrap(args.config_path)
    paster.setup_logging(args.config_path)
    log = logging.getLogger('reconcile_keto')

    from lingvodoc import keto_client, models

    namespaces = (
        [s.strip() for s in args.namespaces.split(',')]
        if args.namespaces else
        TARGET_NAMESPACES)

    overall = {'walked': 0, 'kept': 0, 'dropped': 0, 'wildcard': 0, 'parse_error': 0}
    per_ns = {}

    for ns in namespaces:
        if ns not in NS_TO_MODELS:
            log.error(f'no NS_TO_MODELS mapping for namespace {ns!r}; skipping')
            continue
        model_names = NS_TO_MODELS[ns]
        per_ns[ns] = {'walked': 0, 'kept': 0, 'dropped': 0, 'wildcard': 0, 'parse_error': 0}
        start = time.monotonic()
        last_report = start

        keto_client._init()
        page_token = ''
        while True:
            resp = keto_client._rel_api_read.get_relationships(
                namespace=ns,
                page_size=args.page_size,
                page_token=page_token)
            for tuple_ in (resp.relation_tuples or []):
                per_ns[ns]['walked'] += 1
                obj = tuple_.object
                try:
                    parsed = parse_object(obj)
                except ValueError as exc:
                    log.warning(
                        f'[{ns}] parse error on object={obj!r}: {exc}')
                    per_ns[ns]['parse_error'] += 1
                    continue
                if parsed[0] == 'wildcard':
                    per_ns[ns]['wildcard'] += 1
                    continue
                if main_db_row_exists(model_names, parsed, models.DBSession, models):
                    per_ns[ns]['kept'] += 1
                else:
                    if args.dry_run:
                        log.info(f'[{ns}] WOULD DROP object={obj} '
                                 f'subject={tuple_.subject_id} '
                                 f'relation={tuple_.relation}')
                    else:
                        keto_client._rel_api.patch_relationships(
                            relationship_patch=[{
                                'action': 'delete',
                                'relation_tuple': tuple_,
                            }])
                    per_ns[ns]['dropped'] += 1

                if time.monotonic() - last_report >= 1.0:
                    log.info(f'[{ns}] walked {per_ns[ns]["walked"]}, '
                             f'kept {per_ns[ns]["kept"]}, '
                             f'dropped {per_ns[ns]["dropped"]}')
                    last_report = time.monotonic()

            page_token = resp.next_page_token or ''
            if not page_token:
                break

        elapsed = time.monotonic() - start
        log.info(f'[{ns}] done in {elapsed:.1f}s — {per_ns[ns]}')
        for k, v in per_ns[ns].items():
            overall[k] += v

    log.info(f'OVERALL: {overall}')

    # Hard fail on parse errors so they get fixed rather than silently
    # accumulated.
    if overall['parse_error'] > 0:
        log.error(f'{overall["parse_error"]} parse errors; investigate')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main() or 0)
