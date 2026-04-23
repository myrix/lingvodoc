"""Chunk 9.5 — analyze the [keto-9.5] log entries from a poison_log run.

Reads a log file (any source containing [keto-9.5] entries), extracts
them, dedupes by caller frame (deepest non-framework stack frame:
file:line), and diffs against the Chunk 7.9 catalog of already-known
legacy-table reader sites. Output: list of NEW caller sites that 7.9's
static grep didn't catch — the actual 9.5 signal.

PREFERRED LOG SOURCE: the pserve's stdout-redirect file (e.g. the
`> /tmp/exp-pserve-3.log` from how pserve was launched). Pyramid's
default filelog handler rotates aggressively (16MB × 8 backups = 144MB
cap) and may roll off early entries during a long test run; the
stdout/console-handler output doesn't rotate, so it's the safer
ground-truth. See poison_log.py docstring "LOG ROTATION CAVEAT".

Usage:
    python -m lingvodoc.scripts.analyze_legacy_access_log \\
        path/to/pyramid.log [--catalog path/to/chunk_7_9/catalog.md]

The 7.9 catalog file is expected to contain file:line references in
the format `path/to/file.py:NNN` (typical grep output embedded in
markdown). Sites mentioned anywhere in the catalog are treated as
"known"; analyzer subtracts them from the observed-caller set.

Excluded by default (paths matching these regexes are skipped):
- lingvodoc/scripts/migrate_to_keto.py — migration source (opted out at runtime, but extra safety)
- lingvodoc/scripts/keto_verify/* — verification procedures (opted out at runtime, but extra safety)
- lingvodoc/scripts/poison_log.py — the logger itself
- /sqlalchemy/ + /pyramid/ + /paste/ — third-party framework frames
- <frozen importlib._bootstrap>, /runpy.py — Python startup boilerplate

Output format:
    NEW caller sites (file:line, unique):
      <file>:<line>   (N hits)   <first-line snippet of stack>
      ...

AUTOFLUSH NOISE AUTO-TAGGING (added 2026-04-23 per chunk_9_5 review):

The "deepest non-framework caller" heuristic mis-attributes SQL emitted
during a SQLAlchemy autoflush/commit to the flush trigger site rather
than the actual mutation site. When the source line at the reported
file:line is literally `DBSession.flush()`, `transaction.manager.commit()`,
or similar, the analyzer prints `[likely autoflush noise: source line is
\\`...\\`]` next to that site. The tag is informational — sites still
appear in the report and contribute to the exit code; the human reading
the output uses the tag as a hint to discount that site rather than
chase it as a real bug. Full rationale + per-site classification workflow
in plans/2026_04_14_keto_permissions/chunk_9_5/README.md.
"""

import argparse
import collections
import linecache
import re
import sys


# Auto-tag heuristic for "the deepest non-framework frame is just a generic
# flush/commit call, not the actual mutation site" pattern.
#
# Why: SQLAlchemy autoflush emits SQL during a `flush()` / `commit()` /
# `_autoflush()` call, which can be in unrelated code (cache layer,
# transaction boundary, autoflush during an unrelated query.update()). The
# analyzer's "deepest non-framework caller" frame attributes the SQL to
# wherever the flush was triggered, NOT where the actual user_to_group_association
# row was added/removed/marked. The actual mutation happened earlier in the
# request and isn't visible in the SQL execution stack.
#
# This tag flags those sites so the human reading the report knows to discount
# them rather than chasing what looks like a bug. See chunk_9_5/README.md
# "Analyzer heuristic limitation" for full rationale.
#
# Patterns match the SOURCE LINE at the reported file:line (read via
# linecache). If the line is literally one of these calls, the site is
# almost certainly an autoflush artifact:
AUTOFLUSH_NOISE_PATTERNS = [
    # Plain explicit flush calls
    re.compile(r'\bDBSession\s*\.\s*flush\s*\('),
    re.compile(r'\bsession\s*\.\s*flush\s*\('),
    re.compile(r'\.\s*flush\s*\(\s*\)'),
    # Commit calls
    re.compile(r'\btransaction\s*\.\s*manager\s*\.\s*commit\s*\('),
    re.compile(r'\btransaction\s*\.\s*commit\s*\('),
    re.compile(r'\bDBSession\s*\.\s*commit\s*\('),
    # Autoflush triggered explicitly (rare but possible)
    re.compile(r'_autoflush\s*\('),
]


def autoflush_noise_tag(file_path, line_no):
    """Read the source line at file_path:line_no via linecache; if it matches
    one of the AUTOFLUSH_NOISE_PATTERNS, return a short tag string. Else None.

    Returns None on any I/O error too — silent best-effort, this is a hint
    not a hard signal.
    """
    if not file_path or not line_no:
        return None
    try:
        line = linecache.getline(file_path, line_no)
    except Exception:
        return None
    if not line:
        return None
    stripped = line.strip()
    for pat in AUTOFLUSH_NOISE_PATTERNS:
        if pat.search(stripped):
            return f'[likely autoflush noise: source line is `{stripped[:80]}`]'
    return None


# Lines we emit from poison_log. Keep this aligned with poison_log._log_sql
# and _wrap_class_init message formats.
ENTRY_RE = re.compile(r'\[keto-9\.5\]\s+(?P<kind>sql|cls)=')

# A stack-trace frame line from traceback.format_stack():
#   File "/path/to/file.py", line N, in function_name
FRAME_RE = re.compile(r'\s*File\s+"(?P<file>[^"]+)",\s+line\s+(?P<line>\d+),\s+in\s+(?P<func>\S+)')

# Default excludes: stack frames in these paths are skipped when picking
# the "deepest non-framework caller" frame.
DEFAULT_EXCLUDES = [
    re.compile(r'lingvodoc/scripts/migrate_to_keto\.py'),
    re.compile(r'lingvodoc/scripts/keto_verify/'),
    re.compile(r'lingvodoc/scripts/poison_log\.py'),
    re.compile(r'lingvodoc/scripts/analyze_legacy_access_log\.py'),
    re.compile(r'/sqlalchemy/'),
    re.compile(r'/pyramid/'),
    re.compile(r'/paste/'),
    re.compile(r'/plaster/'),
    re.compile(r'/site-packages/'),
    re.compile(r'<frozen importlib'),
    re.compile(r'/runpy\.py'),
    re.compile(r'/threading\.py'),
    # Generated-code frames from runtime exec/compile (notably SQLAlchemy's
    # generated cache-key dispatchers and event listener wrappers). These
    # appear as <string>:N or <generated>:N — never an actionable caller.
    re.compile(r'^<.*>$'),
]


def basename(file_path):
    """Extract the basename for catalog comparison.

    Catalog references are usually `acl.py:89` style (no directory).
    Stack frames give absolute paths like /tmp/lingvodoc-exp/lingvodoc/acl.py.
    Normalize both to bare filename for matching.
    """
    return file_path.rsplit('/', 1)[-1]


def is_excluded(file_path):
    return any(p.search(file_path) for p in DEFAULT_EXCLUDES)


def extract_entries(log_path):
    """Yield (kind, statement_or_class, [stack_frame_lines]) tuples."""
    with open(log_path) as f:
        text = f.read()

    # An entry block looks like:
    #   [...] WARNING [keto-9.5] sql=<stmt> | stack=<lines>
    # where `stack=...` continues across multiple log lines (traceback.format_stack
    # produces multi-line output that ends up on the same logical line in the
    # log because we use %s with the joined string). Lines following ` | stack=`
    # until the next log timestamp are the stack body.
    #
    # Split on log-line timestamps (8 digits-dashes-digits at line start) to
    # get one block per entry.
    timestamp_split = re.compile(r'^\d{4}-\d{2}-\d{2}\s', re.MULTILINE)
    blocks = timestamp_split.split(text)

    for block in blocks:
        m = ENTRY_RE.search(block)
        if not m:
            continue
        kind = m.group('kind')
        # Find the stack section (everything after ' | stack=')
        if ' | stack=' not in block:
            continue
        head, _, stack_part = block.partition(' | stack=')
        # Extract the SQL statement / class info from `head`. Format is
        # "[keto-9.5] sql=<statement>" or "[keto-9.5] cls=<info>".
        em = re.search(r'\[keto-9\.5\]\s+(?:sql|cls)=(.*?)$', head, re.DOTALL)
        snippet = (em.group(1) if em else '').strip()
        # Extract frame lines from stack_part.
        frames = []
        for fm in FRAME_RE.finditer(stack_part):
            frames.append(fm.group(0).strip())
        if frames:
            yield (kind, snippet, frames)


def deepest_caller(frames):
    """Pick the deepest stack frame whose file isn't excluded."""
    for frame_line in reversed(frames):
        m = FRAME_RE.match(frame_line)
        if not m:
            continue
        if not is_excluded(m.group('file')):
            return m.group('file'), int(m.group('line')), m.group('func')
    return None


def load_catalog_known_sites(catalog_path):
    """Parse catalog.md to extract known (basename, symbol) pairs.

    Catalog structure (Round-N Chunk 7.9 format):

        ### In `lingvodoc/utils/creation.py`

        | Symbol | Line | Refs | Propagative |
        |---|---|---:|---|
        | `add_user_to_group` | `:74` | 41 (in 14 files) | Y — primary grant helper |
        | `edit_role` | `:873` | ... |

    Returns a set of (basename, symbol) tuples — e.g.
    {('creation.py', 'add_user_to_group'), ('creation.py', 'edit_role'), ...}.

    Filtering by (basename, symbol) is stricter than basename-only: a
    file can be in the catalog for some cataloged symbols (`add_user_to_group`)
    while still hosting non-cataloged writer sites (`create_dbdictionary` —
    found post-Phase-4a via Chunk 11 shadow window). Basename-only filter
    suppresses the latter; (basename, symbol) filter surfaces it.

    Class methods in the catalog (e.g. `Context.acl_check`) are stored by
    their last dotted component (`acl_check`) because the analyzer's
    deepest-frame heuristic reports bare function names, not dotted paths.
    Minor collision risk (two classes with same method name in one file)
    accepted; not observed in the current catalog.
    """
    if catalog_path is None:
        return set()
    with open(catalog_path) as f:
        text = f.read()

    sites = set()
    current_files = None

    # Match "### In `path/file.py`" or "### In path/file.py" (with or
    # without backticks). Multiple .py tokens (e.g. "gql_basegroup.py +
    # gql_group.py") are both captured.
    header_re = re.compile(r'^###\s+In\s+(.+)$')
    any_heading_re = re.compile(r'^###\s')
    # Table-row first-column symbol: "| `symbol` | ..." or "| symbol | ...".
    # Excludes separator rows ("|---|---|") and header row ("| Symbol |").
    row_re = re.compile(r'^\|\s*`?([A-Za-z_][A-Za-z_0-9.]*)`?\s*\|')

    for raw_line in text.split('\n'):
        line = raw_line.rstrip()

        # Section transition handling
        m_any = any_heading_re.match(line)
        if m_any:
            m_in = header_re.match(line)
            if m_in:
                # Extract all basenames in the header (handles "X.py + Y.py")
                current_files = [basename(p) for p in re.findall(r'[\w/]+\.py', m_in.group(1))]
            else:
                current_files = None
            continue

        if current_files is None:
            continue

        m_row = row_re.match(line)
        if not m_row:
            continue

        symbol = m_row.group(1)
        if symbol in ('Symbol',):  # header row
            continue

        # For class-qualified symbols ("Context.acl_check"), take last
        # dotted component (frame.func is the bare method name).
        last = symbol.rsplit('.', 1)[-1]
        for bn in current_files:
            sites.add((bn, last))

    return sites


def main():
    parser = argparse.ArgumentParser(
        description='Analyze [keto-9.5] poison_log entries; emit NEW caller sites '
                    '(observed in run minus already-known from Chunk 7.9 catalog).')
    parser.add_argument('log_path', help='Path to log file containing [keto-9.5] entries.')
    parser.add_argument(
        '--catalog', default=None,
        help='Path to Chunk 7.9 catalog.md (for diffing observed vs known sites). '
             'Optional — if omitted, emits all observed sites without subtraction.')
    parser.add_argument(
        '--show-stacks', action='store_true',
        help='For each new caller, print one full stack trace example.')
    parser.add_argument(
        '--show-expected', action='store_true',
        help='Also list caller sites matching a catalog-known (file, symbol) pair (default: hide; show only NEW).')
    parser.add_argument(
        '--sql-snippet-len', type=int, default=120,
        help='Per-site SQL snippet length to show alongside file:line (default: 120).')
    args = parser.parse_args()

    known_sites = load_catalog_known_sites(args.catalog)
    # Also compute the set of files the catalog knows at all, for a
    # looser diagnostic message distinguishing "file has some cataloged
    # symbols but this one isn't among them" from "file not catalog at all".
    known_files = {bn for (bn, _sym) in known_sites}
    print(f'[analyzer] loaded {len(known_sites)} (file, symbol) pairs from catalog '
          f'across {len(known_files)} files'
          if args.catalog else '[analyzer] no catalog supplied; reporting all observed sites')

    # caller_site -> dict with hits, kinds, sample_stack, sample_full_path,
    # sample_func, sample_snippet
    callers = collections.defaultdict(lambda: {
        'hits': 0, 'kinds': set(), 'stack': None,
        'full_path': None, 'func': None, 'snippet': None,
    })
    total_entries = 0

    for kind, snippet, frames in extract_entries(args.log_path):
        total_entries += 1
        deepest = deepest_caller(frames)
        if deepest is None:
            continue
        file_path, line, func = deepest
        # Key on (basename, line). Basename for catalog matching; line
        # for distinguishing multiple sites within one file (rough — line
        # numbers may have shifted since 7.9 but absolute matching isn't
        # the goal; we want unique-call-site precision in the OBSERVED set).
        key = (basename(file_path), line)
        c = callers[key]
        c['hits'] += 1
        c['kinds'].add(kind)
        if c['stack'] is None:
            c['stack'] = frames
            c['full_path'] = file_path
            c['func'] = func
            c['snippet'] = snippet

    print(f'[analyzer] processed {total_entries} [keto-9.5] entries → {len(callers)} unique caller sites')

    # Filter by (basename, symbol). A site goes to NEW unless the catalog
    # explicitly lists this file+symbol pair. If the file is in catalog but
    # for a different symbol, the new site still surfaces (the post-shadow
    # Chunk 11 finding — catalog had creation.py for `add_user_to_group` but
    # `create_dbdictionary` writers were invisible under basename-only match).
    def is_known(k):
        c = callers[k]
        return (k[0], c['func']) in known_sites

    new_sites = sorted(k for k in callers if not is_known(k))
    expected_sites = sorted(k for k in callers if is_known(k))

    def emit_site(key):
        c = callers[key]
        # Compact one-line summary: file:line in func — hits N kinds=...
        print(f'  {c["full_path"]}:{key[1]} in {c["func"]}()  '
              f'hits={c["hits"]}  kinds={sorted(c["kinds"])}')
        # Auto-tag obvious autoflush/commit noise (the deepest-frame heuristic
        # mis-attributes SQLAlchemy autoflush emissions to the flush trigger
        # site rather than the actual mutation). When the source line at
        # file:line is literally a flush()/commit() call, hint the human.
        noise_tag = autoflush_noise_tag(c['full_path'], key[1])
        if noise_tag:
            print(f'      {noise_tag}')
        # SQL/class snippet
        snippet = (c['snippet'] or '').replace('\n', ' ')
        if snippet:
            trunc = snippet[:args.sql_snippet_len]
            ellipsis = '...' if len(snippet) > args.sql_snippet_len else ''
            print(f'      sample: {trunc}{ellipsis}')
        if args.show_stacks and c['stack']:
            for frame in c['stack']:
                print(f'      {frame}')
            print()

    if args.show_expected:
        print(f'\n[analyzer] {len(expected_sites)} EXPECTED caller sites (file+symbol in catalog):')
        for key in expected_sites:
            emit_site(key)
    else:
        print(f'\n[analyzer] {len(expected_sites)} EXPECTED caller sites (file+symbol in catalog) — '
              f'use --show-expected to list')

    print(f'\n[analyzer] {len(new_sites)} NEW caller sites (file+symbol NOT in 7.9 catalog):\n')
    for key in new_sites:
        c = callers[key]
        # Diagnostic: show whether basename alone was in catalog (= the
        # pre-fix looser match) to distinguish "file never cataloged" from
        # "file partially cataloged, this symbol missed".
        if key[0] in known_files:
            print(f'  [file basename in catalog but symbol `{c["func"]}` not among cataloged symbols]')
        emit_site(key)

    return 0 if not new_sites else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
