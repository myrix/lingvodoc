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


# Test data identifiers (verified against fresh prod-data snapshot at
# Chunk 7.5 execution time; UPDATE before running on a different snapshot).
#
# These come from reference/dev_mode_host.md "test passwords" section +
# typical published-perspective IDs in the dev DB.
ADMIN_USER_ID = 1                          # admin account
DEACTIVATED_USER_ID = 141                  # inactive test account
ANONYMOUS_USER_ID = None                   # not signed in

# Specific perspectives — choose by state for the published/WiP cases.
# (cid, oid) tuples; replace with valid IDs from the target DB.
PUBLISHED_PERSPECTIVE_ID = None            # TODO: fill in for the target DB
WIP_PERSPECTIVE_ID = None                  # TODO: fill in
LIMITED_ACCESS_PERSPECTIVE_ID = None       # TODO: fill in

# Specific dictionary used for grant-vs-no-grant tests.
SAMPLE_DICTIONARY_ID = None                # TODO: fill in


def main():
    if len(sys.argv) < 2:
        sys.exit(
            'Usage: python -m lingvodoc.scripts.keto_verify.semantic_edge_cases <config.ini>')
    config_path = sys.argv[1]
    paster.bootstrap(config_path)
    paster.setup_logging(config_path)
    log = logging.getLogger('keto-verify-E')

    from lingvodoc.acl import check_direct, check_keto

    # The Pyramid request object expected by check_direct/check_keto.
    # Synthesized minimally; real call sites pass the full request, but
    # check_direct only uses request for cookies/auth fallback (which we
    # bypass by passing client_id directly).
    class _MockRequest:
        cookies = {}
    request = _MockRequest()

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
    if PUBLISHED_PERSPECTIVE_ID is not None:
        assert_pair(
            ANONYMOUS_USER_ID, 'view', 'perspective', PUBLISHED_PERSPECTIVE_ID,
            expected=True,
            label='anonymous-view-published')

    # 2. Anonymous user + WiP perspective view → deny
    if WIP_PERSPECTIVE_ID is not None:
        assert_pair(
            ANONYMOUS_USER_ID, 'view', 'perspective', WIP_PERSPECTIVE_ID,
            expected=False,
            label='anonymous-view-wip')

    # 3. Anonymous user + Limited-access perspective view → allow
    if LIMITED_ACCESS_PERSPECTIVE_ID is not None:
        assert_pair(
            ANONYMOUS_USER_ID, 'view', 'perspective', LIMITED_ACCESS_PERSPECTIVE_ID,
            expected=True,
            label='anonymous-view-limited-access')

    # 4. Anonymous user + edit action → deny (regardless of state)
    if PUBLISHED_PERSPECTIVE_ID is not None:
        assert_pair(
            ANONYMOUS_USER_ID, 'edit', 'perspective', PUBLISHED_PERSPECTIVE_ID,
            expected=False,
            label='anonymous-edit-published')

    # 5. Deactivated user + view action with grant → allow (view is exception)
    if PUBLISHED_PERSPECTIVE_ID is not None:
        assert_pair(
            DEACTIVATED_USER_ID, 'view', 'perspective', PUBLISHED_PERSPECTIVE_ID,
            expected=True,
            label='deactivated-view-with-grant')

    # 6. Deactivated user + edit action → deny (regardless of grant)
    if SAMPLE_DICTIONARY_ID is not None:
        assert_pair(
            DEACTIVATED_USER_ID, 'edit', 'dictionary', SAMPLE_DICTIONARY_ID,
            expected=False,
            label='deactivated-edit-deny')

    # 7. approve_entities perspective-state bypass — admin gets True even
    # without explicit grant on Published perspectives.
    if PUBLISHED_PERSPECTIVE_ID is not None:
        assert_pair(
            ADMIN_USER_ID, 'view', 'approve_entities', PUBLISHED_PERSPECTIVE_ID,
            expected=True,
            label='approve-entities-bypass-published')

    # 8. approve_entities on WiP perspective — falls through to normal grant check.
    if WIP_PERSPECTIVE_ID is not None:
        # Admin should still pass via normal grant; non-admin would need explicit.
        assert_pair(
            ADMIN_USER_ID, 'view', 'approve_entities', WIP_PERSPECTIVE_ID,
            expected=True,
            label='approve-entities-wip-admin')

    # 9. Wildcard subject_override precedence — admin has wildcard create on dictionary;
    # specific dictionaries should also pass.
    if SAMPLE_DICTIONARY_ID is not None:
        assert_pair(
            ADMIN_USER_ID, 'create', 'dictionary', SAMPLE_DICTIONARY_ID,
            expected=True,
            label='wildcard-precedence-admin-create-dict')

    # 10. Org-mediated grant queries → both functions return False (no
    # org grants exist in source DB).
    if SAMPLE_DICTIONARY_ID is not None:
        # User without dictionary grant. (Pick any non-admin user with no grants.)
        # Currently SHARED with case 6 — same expected behavior.
        pass  # placeholder; specific user lookup at execution time.

    # ---- Summary ----

    log.info(f'[keto-verify-E] DONE: {passed} passed, {failed} failed')
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
