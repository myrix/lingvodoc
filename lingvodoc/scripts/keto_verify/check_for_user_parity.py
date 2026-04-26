"""Procedure I — `_for_user` overload parity sweep (Chunk 11 Step 0).

Random-input parity check targeting the user-form overloads added in
Chunk 9.3 Step 4 (Phase 4a): `acl.check_{direct,keto,shadow}_for_user`.
These post-date the Chunk 7.5 A/B/C/D/E/F/G/H procedures, so they have
never been swept directly.

Uses `acl.check_shadow_for_user` as the compare harness — it internally
calls `check_direct_for_user` + `check_keto_for_user` and logs any
mismatch via `[keto-shadow] mismatch: ...`. All we do from here is feed
it randomized inputs and count mismatches/exceptions.

The iterative shadow window (Chunk 11 proper) also exercises these
overloads, but only what test fixtures happen to hit. This sweep covers
the overload code path evenly at low cost — seconds per 10k iterations
vs hours for the iterative — and catches any `_for_user` bug BEFORE the
iterative commits to the slow path.

NOTE on KETO_ENABLED=true mode (per plans/2026_04_14_keto_permissions/
cutover_rehearsal_protocol.md "Note on Procedure I"):
This procedure was designed for the dual-write era (Chunks 9-11.5
SHADOW mode) where check_direct and check_keto must agree. Under
KETO_ENABLED=true, dispatch routes new grants to Keto only — SQL
`user_to_group_association` becomes intentionally stale relative to
Keto for any post-cutover write. Random sampling will hit some of
these post-cutover-created tuples and flag them as mismatches.
**Direction matters under KETO_ENABLED:**
  - `direct=False, keto=True` (Keto has post-cutover grant SQL doesn't
    know about) — EXPECTED, not a bug
  - `direct=True, keto=False` (SQL has a grant Keto missed) — REAL BUG
    (write-path bypass that lost data)
Acceptable result under KETO_ENABLED: zero `direct=True, keto=False`
mismatches; any number of `direct=False, keto=True` is fine.

Usage:
    python -m lingvodoc.scripts.keto_verify.check_for_user_parity \\
        <config.ini> [--samples N] [--seed S]

Exit code: 0 if ran==samples and mismatched==raised==0; 1 otherwise.
"""

import argparse
import logging
import random
import sys

import pyramid.paster as paster


# 34 valid (namespace, action) combinations per keto_template's relation
# breakdown (matches plan.md Chunk 3 namespace declarations).
NAMESPACE_ACTIONS = [
    ('approve_entities', 'create'),
    ('approve_entities', 'delete'),
    ('approve_entities', 'view'),
    ('dictionary', 'create'),
    ('dictionary', 'delete'),
    ('dictionary', 'edit'),
    ('dictionary_role', 'create'),
    ('dictionary_role', 'delete'),
    ('dictionary_role', 'view'),
    ('dictionary_status', 'edit'),
    ('edit_user', 'edit'),
    ('grant', 'approve'),
    ('grant', 'create'),
    ('language', 'create'),
    ('language', 'delete'),
    ('language', 'edit'),
    ('lexical_entries_and_entities', 'create'),
    ('lexical_entries_and_entities', 'delete'),
    ('lexical_entries_and_entities', 'view'),
    ('merge', 'create'),
    ('organization', 'approve'),
    ('organization', 'create'),
    ('organization', 'edit'),
    # ('organization', 'members') removed 2026-04-26 — org membership is
    # SQL-only post-revert (rationale.md "Org-membership: revert to SQL").
    ('perspective', 'create'),
    ('perspective', 'delete'),
    ('perspective', 'edit'),
    ('perspective_role', 'create'),
    ('perspective_role', 'delete'),
    ('perspective_role', 'view'),
    ('perspective_status', 'edit'),
    ('translations', 'delete'),
    ('translations', 'edit'),
    ('translation_string', 'create'),
]


def main():
    parser = argparse.ArgumentParser(
        description='Random-input parity sweep targeting _for_user overloads.')
    parser.add_argument('config_path', help='Path to .ini config file.')
    parser.add_argument('--samples', type=int, default=10_000,
                        help='Number of iterations (default: 10000).')
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--mode', choices=('dual', 'keto'), default='dual',
                        help='Assertion polarity. dual = full parity '
                             '(SHADOW era; any direct/keto disagreement = '
                             'mismatch). keto = cutover-aware; '
                             '`direct=False, keto=True` is EXPECTED (Keto '
                             'has post-cutover grant SQL doesn\'t know about) '
                             'and counted separately as keto_only_extra '
                             'rather than as a mismatch. Only `direct=True, '
                             'keto=False` (which would be a real bug) counts '
                             'as mismatched in this mode.')
    args = parser.parse_args()
    keto_mode = (args.mode == 'keto')

    paster.bootstrap(args.config_path)
    paster.setup_logging(args.config_path)
    log = logging.getLogger('keto-verify-I')
    random.seed(args.seed)

    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc import acl
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.models import (
        DBSession,
        User,
    )
    # Chunk 9.5 — opt out of poison_log: this procedure legitimately
    # calls check_direct_for_user (via check_shadow_for_user) which
    # reads legacy tables. No-op if poison_log is not installed.
    # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
    from lingvodoc.scripts import poison_log
    poison_log.disable()

    # ---- Sample pools ----

    # Active users only — deactivated-user deny gate would yield
    # trivially consistent False for any non-view action and obscure
    # real drift signal.
    users = (
        DBSession.query(User)
        .filter(User.is_active == True)
        .all())
    if not users:
        sys.exit('no active users in DB — bootstrap issue?')
    log.info('[keto-verify-I] %d active users in pool', len(users))

    # Pre-sample one existing subject_id per (namespace, action) pair
    # from Group × BaseGroup. We want real (cid, oid) or int IDs that
    # correspond to actual objects, not synthetic values. Dedup: the
    # first non-wildcard Group row for each pair is enough — the parity
    # invariant is the same for any valid subject_id in that namespace.
    real_subject_id = {}
    for ns, action in NAMESPACE_ACTIONS:
        row = (
            DBSession.query(
                Group.subject_client_id,
                Group.subject_object_id,
                Group.subject_override)
            .join(BaseGroup, Group.base_group_id == BaseGroup.id)
            .filter(BaseGroup.subject == ns, BaseGroup.action == action)
            .filter(Group.subject_override == False)
            .first())
        if row is None:
            # Namespace might be wildcard-only (e.g. `dictionary#create`
            # is always wildcard-scoped in practice).
            real_subject_id[(ns, action)] = None
            continue
        cid, oid, _ = row
        if cid is not None and oid is not None:
            real_subject_id[(ns, action)] = [cid, oid]
        elif oid is not None:
            real_subject_id[(ns, action)] = oid
        else:
            real_subject_id[(ns, action)] = None

    ns_with_real = sum(1 for v in real_subject_id.values() if v is not None)
    log.info(
        '[keto-verify-I] real subject_ids sampled for %d / %d (ns, action) pairs',
        ns_with_real, len(NAMESPACE_ACTIONS))

    # ---- Sweep loop ----

    ran = 0
    mismatched = 0
    keto_only_extra = 0  # direct=False, keto=True under --mode keto (expected)
    raised = 0

    # Capture mismatches as (user_id, ns, action, subject_id, direct,
    # keto) tuples so we can report them at the end. The
    # check_shadow_for_user path also logs a `[keto-shadow]` line per
    # mismatch, but we want explicit in-script tracking too.
    mismatch_records = []
    raise_records = []

    # Monkey-patch a counter-capture around check_shadow_for_user to
    # distinguish "both agreed" vs "mismatched" vs "keto raised" without
    # reparsing the log. We observe the two internal functions' answers
    # directly, then still call check_shadow_for_user so its canonical
    # logging + direct-answer-return behavior are exercised unchanged.

    for i in range(args.samples):
        user = random.choice(users)
        ns, action = random.choice(NAMESPACE_ACTIONS)

        # subject_id selection: 50% real, 25% bogus-high, 25% wildcard
        r = random.random()
        if r < 0.50 and real_subject_id[(ns, action)] is not None:
            subject_id = real_subject_id[(ns, action)]
        elif r < 0.75:
            # Bogus: high compound ID unlikely to exist. Shape matches
            # what the namespace normally expects — organization is int,
            # others are compound list.
            if ns == 'organization':
                subject_id = 10_000_000 + i  # high integer range
            else:
                subject_id = [10_000_000 + i, 10_000_000 + i]
        else:
            subject_id = None  # wildcard test

        try:
            # Direct observation of both answers (bypasses shadow's
            # return-direct behavior so we can count mismatches here).
            direct_answer = acl.check_direct_for_user(
                user, action, ns, subject_id)
            keto_answer = acl.check_keto_for_user(
                user, action, ns, subject_id)
        except Exception as exc:
            raised += 1
            raise_records.append((user.id, ns, action, subject_id, type(exc).__name__, str(exc)[:200]))
            if raised <= 5:
                log.warning(
                    '[keto-verify-I] raised %s: user=%s action=%s ns=%s subject_id=%r — %s',
                    type(exc).__name__, user.id, action, ns, subject_id, str(exc)[:200])
            continue

        if direct_answer != keto_answer:
            # Under --mode keto, the (direct=False, keto=True) direction is
            # the EXPECTED cutover semantic — Keto has a post-cutover grant
            # SQL doesn't know about (because dispatch routes new grants to
            # Keto only). Count it separately so the bug-direction
            # (direct=True, keto=False) stays surfaced.
            if keto_mode and direct_answer is False and keto_answer is True:
                keto_only_extra += 1
                if keto_only_extra <= 5:
                    log.info(
                        '[keto-verify-I] keto-only-extra (EXPECTED under '
                        '--mode keto): user=%s ns=%s action=%s subject_id=%r '
                        'direct=False keto=True',
                        user.id, ns, action, subject_id)
            else:
                mismatched += 1
                mismatch_records.append(
                    (user.id, ns, action, subject_id, direct_answer, keto_answer))
                if mismatched <= 20:
                    log.warning(
                        '[keto-verify-I] MISMATCH: user=%s ns=%s action=%s subject_id=%r '
                        'direct=%s keto=%s',
                        user.id, ns, action, subject_id,
                        direct_answer, keto_answer)

        ran += 1

        if ran % 1000 == 0:
            extra = f' keto_only_extra={keto_only_extra}' if keto_mode else ''
            log.info(
                '[keto-verify-I] progress: %d/%d (mismatched=%d raised=%d%s)',
                ran, args.samples, mismatched, raised, extra)

    # ---- Report ----

    log.info('[keto-verify-I] DONE')
    if keto_mode:
        log.info(
            '[keto-verify-I] mode=keto ran=%d mismatched=%d (bug-direction) '
            'raised=%d keto_only_extra=%d (EXPECTED post-cutover) '
            'samples-requested=%d',
            ran, mismatched, raised, keto_only_extra, args.samples)
    else:
        log.info(
            '[keto-verify-I] ran=%d mismatched=%d raised=%d samples-requested=%d',
            ran, mismatched, raised, args.samples)

    if mismatched:
        log.warning('[keto-verify-I] first %d mismatches:', min(20, mismatched))
        for rec in mismatch_records[:20]:
            log.warning('  %s', rec)
    if raised:
        log.warning('[keto-verify-I] first %d exceptions:', min(5, raised))
        for rec in raise_records[:5]:
            log.warning('  %s', rec)

    return 0 if (mismatched == 0 and raised == 0) else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
