"""Chunk 9.5 — analyze the [keto-9.5] log entries from a poison_log run.

Reads pyramid.log (or any log file passed as positional arg), extracts
the [keto-9.5] entries, dedupes by caller frame (top non-framework
stack frame: file:line), and diffs against the Chunk 7.9 catalog of
already-known legacy-table reader sites. Output: list of NEW caller
sites that 7.9's static grep didn't catch — the actual 9.5 signal.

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
]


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
        # Statement / class info is in head between the entry marker and ' | '.
        # We don't rigorously parse it — analyzer only needs the stack frames.
        # Extract frame lines from stack_part.
        frames = []
        for fm in FRAME_RE.finditer(stack_part):
            frames.append(fm.group(0).strip())
        if frames:
            yield (kind, head.strip(), frames)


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
    """Extract `path/to/file.py:NNN` references from the catalog.

    Returns a set of `(file_path, line)` tuples. Loose match —
    catalog_path is markdown so we just regex for filename:line patterns.
    """
    if catalog_path is None:
        return set()
    with open(catalog_path) as f:
        text = f.read()
    sites = set()
    for m in re.finditer(r'(\S+\.py):(\d+)', text):
        sites.add((m.group(1), int(m.group(2))))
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
    args = parser.parse_args()

    known_sites = load_catalog_known_sites(args.catalog)
    print(f'[analyzer] loaded {len(known_sites)} known sites from catalog'
          if args.catalog else '[analyzer] no catalog supplied; reporting all observed sites')

    # caller_site -> (hit_count, kind_set, sample_stack_lines)
    callers = collections.defaultdict(lambda: [0, set(), None])
    total_entries = 0

    for kind, head, frames in extract_entries(args.log_path):
        total_entries += 1
        deepest = deepest_caller(frames)
        if deepest is None:
            continue
        file_path, line, func = deepest
        key = (file_path, line)
        callers[key][0] += 1
        callers[key][1].add(kind)
        if callers[key][2] is None:
            callers[key][2] = frames

    print(f'[analyzer] processed {total_entries} [keto-9.5] entries → {len(callers)} unique caller sites')

    # Subtract known from observed.
    new_sites = sorted(set(callers.keys()) - known_sites,
                       key=lambda x: (x[0], x[1]))
    print(f'[analyzer] {len(new_sites)} NEW caller sites (not in 7.9 catalog):\n')

    for key in new_sites:
        hits, kinds, stack = callers[key]
        print(f'  {key[0]}:{key[1]}   hits={hits}  kinds={sorted(kinds)}')
        if args.show_stacks and stack:
            for frame in stack:
                print(f'      {frame}')
            print()

    return 0 if not new_sites else 1


if __name__ == '__main__':
    sys.exit(main() or 0)
