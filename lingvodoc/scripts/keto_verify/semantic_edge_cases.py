"""Procedure E — semantic edge-case assertions.

Hand-curated assertions for documented quirks in the permission semantics.
Reviewer-readable: a human can confirm each is the desired semantic in
5 minutes.

Catches semantic errors in check_keto() body (Chunk 7) that other
sweep procedures might miss because they sample at low coverage.

Usage:
    python -m lingvodoc.scripts.keto_verify.semantic_edge_cases <config.ini>

Each assertion is paired: check_direct(...) produces a known result, AND
check_keto(...) must agree with it (also matching the documented
semantic). Both checks happen — if either disagrees with the documented
expectation, the assertion fails.
"""

import logging
import sys

import pyramid.paster as paster


# Test data identifiers — filled in 2026-04-24 from the dev DB snapshot
# currently in container (workspace lingvodoc DB). UPDATE if run on a
# different snapshot.
#
# Client IDs, not user IDs — check_keto/check_direct take client_id,
# resolve to user internally via Client.get_user_by_client_id.
ADMIN_CLIENT_ID = 2                        # client belonging to admin user (id=1)
DEACTIVATED_CLIENT_ID = 2999               # client belonging to inactive user 141
ANONYMOUS_CLIENT_ID = None                 # not signed in

# Specific perspectives — tuple (client_id, object_id).
PUBLISHED_PERSPECTIVE_ID = (69, 5)         # Published state
WIP_PERSPECTIVE_ID = (1328, 2)             # WiP state
LIMITED_ACCESS_PERSPECTIVE_ID = (1574, 195278)  # Limited access state

# Specific dictionary used for grant-vs-no-grant tests.
# (3206, 5) is a dictionary where user 141 (deactivated) has dictionary/delete grant —
# exercises the deactivated-user deny gate meaningfully.
SAMPLE_DICTIONARY_ID = (3206, 5)


def main():
    if len(sys.argv) < 2:
        sys.exit(
            'Usage: python -m lingvodoc.scripts.keto_verify.semantic_edge_cases <config.ini>')
    config_path = sys.argv[1]
    pyramid_env = paster.bootstrap(config_path)
    paster.setup_logging(config_path)
    log = logging.getLogger('keto-verify-E')

    from lingvodoc.acl import check_direct, check_keto

    # Use the real Pyramid request from bootstrap so check_direct can
    # access request.registry.settings for desktop/central-server gates.
    request = pyramid_env['request']

    failed = 0
    passed = 0

    def assert_pair(client_id, action, subject, subject_id, expected, label):
        nonlocal failed, passed
        d = check_direct(client_id, request, action, subject, subject_id)
        k = check_keto(client_id, request, action, subject, subject_id)
        ok = (d == expected and k == expected)
        agree = (d == k)
        if ok:
            passed += 1
            log.info(f'[keto-verify-E] PASS  {label}  direct={d} keto={k}')
        else:
            failed += 1
            log.error(f'[keto-verify-E] FAIL  {label}  direct={d} keto={k} expected={expected} agree={agree}')

    # 1. Anonymous user + Published perspective view → allow
    assert_pair(
        ANONYMOUS_CLIENT_ID, 'view', 'perspective', PUBLISHED_PERSPECTIVE_ID,
        expected=True,
        label='anonymous-view-published')

    # 2. Anonymous user + WiP perspective view → deny
    assert_pair(
        ANONYMOUS_CLIENT_ID, 'view', 'perspective', WIP_PERSPECTIVE_ID,
        expected=False,
        label='anonymous-view-wip')

    # 3. Anonymous user + Limited-access perspective view → allow
    assert_pair(
        ANONYMOUS_CLIENT_ID, 'view', 'perspective', LIMITED_ACCESS_PERSPECTIVE_ID,
        expected=True,
        label='anonymous-view-limited-access')

    # 4. Anonymous user + edit action → deny (regardless of state)
    assert_pair(
        ANONYMOUS_CLIENT_ID, 'edit', 'perspective', PUBLISHED_PERSPECTIVE_ID,
        expected=False,
        label='anonymous-edit-published')

    # 5. Deactivated user + view action with grant → allow (view action
    # bypasses the deactivation gate). User 141 has
    # lexical_entries_and_entities/view grant on (3339, 43); no
    # approve_entities-style state bypass applies here, so a straight
    # grant check via the deactivated-user/view allowlist path.
    assert_pair(
        DEACTIVATED_CLIENT_ID, 'view', 'lexical_entries_and_entities', (3339, 43),
        expected=True,
        label='deactivated-view-with-grant')

    # 6. Deactivated user + edit action → deny (regardless of grant)
    assert_pair(
        DEACTIVATED_CLIENT_ID, 'edit', 'dictionary', SAMPLE_DICTIONARY_ID,
        expected=False,
        label='deactivated-edit-deny')

    # 7. approve_entities perspective-state bypass — admin gets True
    # on Published perspectives regardless of explicit grant.
    assert_pair(
        ADMIN_CLIENT_ID, 'view', 'approve_entities', PUBLISHED_PERSPECTIVE_ID,
        expected=True,
        label='approve-entities-bypass-published')

    # 8. approve_entities on WiP perspective — falls through to normal grant check.
    # Admin has wildcard, so passes.
    assert_pair(
        ADMIN_CLIENT_ID, 'view', 'approve_entities', WIP_PERSPECTIVE_ID,
        expected=True,
        label='approve-entities-wip-admin')

    # 9. Wildcard subject_override precedence — admin has wildcard create on
    # dictionary; specific dictionaries should pass via the wildcard.
    assert_pair(
        ADMIN_CLIENT_ID, 'create', 'dictionary', SAMPLE_DICTIONARY_ID,
        expected=True,
        label='wildcard-precedence-admin-create-dict')

    # ---- Summary ----

    log.info(f'[keto-verify-E] DONE: {passed} passed, {failed} failed')
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
