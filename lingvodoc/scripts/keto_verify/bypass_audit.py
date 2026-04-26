"""Codified bypass-shape audit for Chunk 11.7-style dispatch-bypass detection.

Implements the 9-pattern static-grep recipe + AST-based import inventory
that the cutover_rehearsal v1→v2 audit cycle settled on as the
reproducible methodology for finding A1 dispatch-bypass sites
(callsites that read or write the legacy permission tables directly,
bypassing the dispatch chain).

Usage:
    python -m lingvodoc.scripts.keto_verify.bypass_audit \\
        [--root /path/to/lingvodoc/lingvodoc] \\
        [--include-comments] [--ast-only] [--patterns-only]

Default --root is the lingvodoc package directory of this script.

Output: prints per-pattern hit counts + per-file aggregate + AST
import inventory. Exit code 0 if no non-excluded hits in the smoking-
gun patterns; 1 otherwise.

Recipe origin: see plans/2026_04_14_keto_permissions/cutover_rehearsal/
audit_completeness.md "The corrected methodology — 9 patterns" for
the per-pattern rationale + why earlier audits missed sites.

Pattern set:

| Pattern | Description |
|---|---|
| A | `user_to_group_association.c.` (raw assoc-table SQL) |
| B | `organization_to_group_association.c.` (vacuous in current data) |
| C | `(dbGroup\\|Group)\\.users` (ORM backref, perm-deriving) |
| D | `(dbUser\\|User)\\.groups` (User → Group backref) |
| E | `(user\\|userlogged\\|admin\\|client\\|creator\\|owner)\\.(groups\\|organizations)` |
| F | `(dbGroup\\|Group)\\.subject_override` (used in SQL filters) |
| G | `(dbBaseGroup\\|BaseGroup)\\.(dictionary_default\\|perspective_default)` |
| H | `filter.*subject_override\\s*=\\s*True` (lookup-then-walk pattern) |
| I | `(user\\|userlogged\\|admin\\|client) in (group\\|override_group\\|perm_group)\\.users` |

Excluded paths (legitimate consumers / migration tooling):
- scripts/migrate/, scripts/restore_entities_fields/
- scripts/migrate_to_keto.py
- scripts/keto_verify/ (sweep procedures)
- scripts/poison_log.py, scripts/analyze_legacy_access_log.py
- permissions.py, acl.py (the dispatch primitives themselves)
- models.py (class definitions)
- cache/caching.py (subprocess config propagation)

Known exemptions in non-excluded code (as of 2026-04-26 — these are
NOT bugs; they're documented intentional uses):

| File:line | Pattern | Why it's allowed |
|---|---|---|
| views/v2/user_and_login.py:633 | E (`user.organizations`) | Org membership is SQL-only post-revert (rationale.md "Org-membership: revert to SQL"). user.organizations IS the source of truth. |
| views/v2/merge.py:149 | H (`subject_override=True` filter) | B' site for Chunk 11.8 (BaseGroup lookup feeding dispatched grant — works through cutover, breaks at alembic drop) |
| scripts/initializedb.py:487 | H | Bucket C for Chunk 12 (legacy seed removal) |

Exit code 0 if 0 pattern hits in non-excluded code; 1 otherwise.
After Chunk 11.8 lands (resolves the merge.py:149 B' site) and Chunk 12
lands (removes the initializedb.py legacy seed), only the
user_and_login.py:633 hit remains, and it's structural — that file
intentionally reads SQL. At that point either bump exclusions to
include user_and_login.py:633 OR document the steady-state "1 known
hit" as the expected baseline.

For now, operators should manually verify post-run that the hits
correspond to the known exemptions above; any NEW hit is a
regression.
"""

import argparse
import ast
import os
import re
import sys

# 9 bypass-shape patterns. Order matches Pattern letter; each is a
# regex that should match anywhere on a code line.
PATTERNS = [
    ('A_user_to_group_assoc', r'user_to_group_association\.c\.'),
    ('B_org_to_group_assoc', r'organization_to_group_association\.c\.'),
    ('C_Group_users_backref', r'\b(dbGroup|Group)\.users\b'),
    ('D_User_groups_backref', r'\b(dbUser|User)\.groups\b'),
    ('E_instance_groups_orgs',
        r'\b(user|userlogged|admin|client|creator|owner)\.(groups|organizations)\b'),
    ('F_Group_subject_override', r'\b(dbGroup|Group)\.subject_override\b'),
    ('G_BaseGroup_default_flags',
        r'\b(dbBaseGroup|BaseGroup)\.(dictionary_default|perspective_default)\b'),
    ('H_filter_subject_override',
        r'filter.*subject_override\s*=\s*True'),
    ('I_user_in_group_users',
        r'\b(user|userlogged|admin|client)\s+in\s+(group|override_group|perm_group)\.users\b'),
]

# Files that legitimately reference legacy permission tables — the
# dispatch primitives themselves, the migration script, sweep
# procedures, debug/discovery tooling.
EXCLUDED_PATH_PATTERNS = [
    re.compile(r'scripts/migrate/'),
    re.compile(r'scripts/restore_entities_fields/'),
    re.compile(r'scripts/migrate_to_keto\.py$'),
    re.compile(r'scripts/keto_verify/'),
    re.compile(r'scripts/poison_log\.py$'),
    re.compile(r'scripts/analyze_legacy_access_log\.py$'),
    re.compile(r'(^|/)permissions\.py$'),
    re.compile(r'(^|/)acl\.py$'),
    re.compile(r'(^|/)models\.py$'),
    re.compile(r'cache/caching\.py$'),
]

LEGACY_SYMBOLS = frozenset((
    'BaseGroup',
    'Group',
    'user_to_group_association',
    'organization_to_group_association',
))


def is_excluded(rel_path):
    """rel_path is relative to the audit root."""
    return any(p.search(rel_path) for p in EXCLUDED_PATH_PATTERNS)


def is_comment_line(line):
    """True if the line, after leading whitespace, starts with #."""
    return line.lstrip().startswith('#')


def is_inline_comment_only(line, match_start):
    """True if the regex match falls within a # comment portion of the line."""
    hash_pos = line.find('#')
    if hash_pos < 0:
        return False
    return match_start > hash_pos


def grep_pattern(root, pattern_name, pattern_regex, include_comments):
    """Return list of (rel_path, line_number, line_text) hits in non-excluded files."""
    rx = re.compile(pattern_regex)
    hits = []
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            if not fn.endswith('.py'):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            if is_excluded(rel):
                continue
            try:
                with open(full, 'r', encoding='utf-8', errors='ignore') as f:
                    for i, line in enumerate(f, 1):
                        m = rx.search(line)
                        if m is None:
                            continue
                        if not include_comments:
                            if is_comment_line(line):
                                continue
                            if is_inline_comment_only(line, m.start()):
                                continue
                        hits.append((rel, i, line.rstrip()))
            except (OSError, UnicodeDecodeError):
                continue
    return hits


def ast_import_inventory(root):
    """Return {rel_path: {alias_name: original_legacy_symbol}} for non-
    excluded *.py files importing any LEGACY_SYMBOLS from lingvodoc.models."""
    inventory = {}
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            if not fn.endswith('.py'):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            if is_excluded(rel):
                continue
            try:
                with open(full, 'r', encoding='utf-8', errors='ignore') as f:
                    src = f.read()
                tree = ast.parse(src)
            except (OSError, SyntaxError, UnicodeDecodeError):
                continue
            imports = {}
            for node in ast.walk(tree):
                if (isinstance(node, ast.ImportFrom)
                        and node.module
                        and 'lingvodoc' in node.module
                        and node.module.split('.')[-1:] == ['models']):
                    for n in node.names:
                        if n.name in LEGACY_SYMBOLS:
                            imports[n.asname or n.name] = n.name
            if imports:
                inventory[rel] = imports
    return inventory


def main():
    parser = argparse.ArgumentParser(
        description='Codified Chunk 11.7 dispatch-bypass audit')
    parser.add_argument(
        '--root', default=None,
        help='Audit root directory (default: lingvodoc package dir).')
    parser.add_argument(
        '--include-comments', action='store_true',
        help='Include comment-line / inline-comment-only matches '
             '(off by default — bypass detection focuses on live code).')
    parser.add_argument(
        '--ast-only', action='store_true',
        help='Skip pattern grep; only emit AST-based import inventory.')
    parser.add_argument(
        '--patterns-only', action='store_true',
        help='Skip AST inventory; only run the 9-pattern grep.')
    args = parser.parse_args()

    if args.root is None:
        # Default to lingvodoc package dir = parent.parent of this script.
        # this script: lingvodoc/lingvodoc/scripts/keto_verify/bypass_audit.py
        # → lingvodoc package: lingvodoc/lingvodoc/
        here = os.path.dirname(os.path.abspath(__file__))
        args.root = os.path.normpath(os.path.join(here, os.pardir, os.pardir))
    root = os.path.abspath(args.root)
    print(f'[bypass-audit] root = {root}')
    print()

    total_hits = 0

    if not args.ast_only:
        print('=== Pattern grep ===')
        for name, pat in PATTERNS:
            hits = grep_pattern(root, name, pat, args.include_comments)
            total_hits += len(hits)
            if not hits:
                print(f'  [{name}] 0 hits — clean')
                continue
            print(f'  [{name}] {len(hits)} hits:')
            for rel, ln, text in hits[:20]:
                print(f'    {rel}:{ln}: {text[:140]}')
            if len(hits) > 20:
                print(f'    ... and {len(hits) - 20} more')
        print()
        print(f'=== Pattern grep total non-excluded hits: {total_hits} ===')
        print()

    if not args.patterns_only:
        inv = ast_import_inventory(root)
        print(f'=== AST-based import inventory: {len(inv)} non-excluded files '
              f'import legacy permission symbols ===')
        for rel in sorted(inv):
            aliases = ', '.join(
                f'{k}({v})' if k != v else k for k, v in inv[rel].items())
            print(f'  {rel}: {aliases}')
        print()

    if args.ast_only:
        return 0
    # Exit code 0 if no pattern hits in non-excluded code.
    return 0 if total_hits == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
