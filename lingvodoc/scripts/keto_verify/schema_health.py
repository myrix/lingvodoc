"""Procedure H — Keto daemon schema health check.

Independent of permission verification proper. Confirms:
1. Keto daemon loads namespaces.ts cleanly (verified externally:
   /var/log/keto.log has no schema-parse errors).
2. Each declared namespace accepts a synthetic write/check/delete
   roundtrip with the expected shape.

Catches Keto config bugs (wrong relation type, wrong subject shape)
that produce silent-wrong-answers from check_keto.

Usage:
    python -m lingvodoc.scripts.keto_verify.schema_health <config.ini>
"""

import logging
import sys
import uuid

import pyramid.paster as paster


# Per plan.md Chunk 3, namespaces and their declared relations:
# Each namespace has 1+ relation; we test each namespace × first-relation
# round-trip. Synthetic tuple uses a high random subject_id to avoid
# colliding with real grants.
NAMESPACE_RELATIONS = {
    'organization':                 ['approve', 'create', 'edit', 'members'],
    'dictionary':                   ['create', 'delete', 'edit'],
    'perspective':                  ['create', 'delete', 'edit'],
    'dictionary_role':              ['create', 'delete', 'view'],
    'perspective_role':             ['create', 'delete', 'view'],
    'dictionary_status':            ['edit'],
    'perspective_status':           ['edit'],
    'approve_entities':             ['create', 'delete', 'view'],
    'lexical_entries_and_entities': ['create', 'delete', 'view'],
    'language':                     ['create', 'delete', 'edit'],
    'translations':                 ['delete', 'edit'],
    'translation_string':           ['create'],
    'edit_user':                    ['edit'],
    'grant':                        ['approve', 'create'],
    'merge':                        ['create'],
}


SYNTHETIC_OBJECT = '__keto_verify_h_synth__'   # high-improbable collision


def main():
    if len(sys.argv) < 2:
        sys.exit(
            'Usage: python -m lingvodoc.scripts.keto_verify.schema_health <config.ini>')
    config_path = sys.argv[1]
    paster.bootstrap(config_path)
    paster.setup_logging(config_path)
    log = logging.getLogger('keto-verify-H')

    from lingvodoc import keto_client

    # High random user_id to avoid colliding with real grants.
    synth_user_id = 999_999_999

    failed = 0
    passed = 0

    for ns, relations in NAMESPACE_RELATIONS.items():
        relation = relations[0]   # test first declared relation per ns
        label = f'{ns}#{relation}'
        try:
            # Insert synthetic tuple
            keto_client.write_tuples([
                (ns, SYNTHETIC_OBJECT, relation, synth_user_id),
            ])

            # Verify check returns True
            check_result = keto_client.check(
                ns, SYNTHETIC_OBJECT, relation, synth_user_id)
            if not check_result:
                log.error(f'[keto-verify-H] FAIL  {label}: insert succeeded but check returned False')
                failed += 1
                continue

            # Delete synthetic tuple
            keto_client.delete_tuple(
                ns, SYNTHETIC_OBJECT, relation, synth_user_id)

            # Verify check returns False after delete
            check_after = keto_client.check(
                ns, SYNTHETIC_OBJECT, relation, synth_user_id)
            if check_after:
                log.error(f'[keto-verify-H] FAIL  {label}: delete succeeded but check still returns True')
                failed += 1
                continue

            log.info(f'[keto-verify-H] PASS  {label}: insert→check→delete→check roundtrip clean')
            passed += 1

        except Exception as exc:
            log.error(f'[keto-verify-H] FAIL  {label}: {type(exc).__name__}: {exc}')
            failed += 1
            # Best-effort cleanup of partial state
            try:
                keto_client.delete_tuple(
                    ns, SYNTHETIC_OBJECT, relation, synth_user_id)
            except Exception:
                pass

    log.info(f'[keto-verify-H] DONE: {passed} passed, {failed} failed across {len(NAMESPACE_RELATIONS)} namespaces')
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
