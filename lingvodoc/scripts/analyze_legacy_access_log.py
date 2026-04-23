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
"""

import argparse
import collections
import re
import sys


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


def load_catalog_known_files(catalog_path):
    """Extract Python file basenames mentioned in the catalog.

    Catalog references are typically `acl.py:89` or `lingvodoc/acl.py`
    style. Line numbers in 7.9 are snapshot-time and may have shifted
    in current source, so matching on basename only is more robust:
    the diff question becomes "did 7.9 know about THIS FILE at all?"
    rather than "did 7.9 know about THIS LINE?" — coarser but resilient.

    Returns a set of basenames (e.g. {'acl.py', 'gql_dictionary.py', ...}).
    """
    if catalog_path is None:
        return set()
    with open(catalog_path) as f:
        text = f.read()
    files = set()
    # Match any *.py basename token, no anchoring. Catalog format varies
    # ('acl.py:89' inline, 'lingvodoc/acl.py' in tables, '`acl.py`' in
    # backticks). Just grab the basename token wherever it appears.
    for m in re.finditer(r'(\w+\.py)\b', text):
        files.add(m.group(1))
    return files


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
        help='Also list caller sites in catalog-known files (default: hide; show only NEW).')
    parser.add_argument(
        '--sql-snippet-len', type=int, default=120,
        help='Per-site SQL snippet length to show alongside file:line (default: 120).')
    args = parser.parse_args()

    known_files = load_catalog_known_files(args.catalog)
    print(f'[analyzer] loaded {len(known_files)} known file basenames from catalog'
          if args.catalog else '[analyzer] no catalog supplied; reporting all observed files')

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

    new_sites = sorted(k for k in callers if k[0] not in known_files)
    expected_sites = sorted(k for k in callers if k[0] in known_files)

    def emit_site(key):
        c = callers[key]
        # Compact one-line summary: file:line in func — hits N kinds=...
        print(f'  {c["full_path"]}:{key[1]} in {c["func"]}()  '
              f'hits={c["hits"]}  kinds={sorted(c["kinds"])}')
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
        print(f'\n[analyzer] {len(expected_sites)} caller sites in EXPECTED files (catalog-known):')
        for key in expected_sites:
            emit_site(key)
    else:
        print(f'\n[analyzer] {len(expected_sites)} caller sites in EXPECTED files (catalog-known) — '
              f'use --show-expected to list')

    print(f'\n[analyzer] {len(new_sites)} caller sites in NEW files (NOT in 7.9 catalog):\n')
    for key in new_sites:
        emit_site(key)

    return 0 if not new_sites else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
