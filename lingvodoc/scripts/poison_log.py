"""Chunk 9.5 — non-destructive logging of legacy permission table access.

When enabled (via `[keto] log_legacy_table_access = true` ini setting,
consumed by lingvodoc.__init__'s [keto]-section parsing), installs hooks
that log every access to the 4 legacy permission tables targeted for
removal in Chunk 12 — without raising. Test suite runs the same as
before; we just collect a side-channel record of every legacy-table
touch with stack traces.

Two complementary hooks (each catches what the other might miss):

- SQLAlchemy `Engine.before_cursor_execute` event listener: pattern-
  matches every executed SQL statement against the 4 legacy table
  names. Catches ORM-generated SELECT/INSERT/UPDATE/DELETE, raw text(),
  session.execute(), alembic queries — anything going through the
  configured Engine.

- Python class `__init__` monkey-patches on BaseGroup + Group: catches
  manual ORM instantiation paths (`g = Group(...)` before flush). Does
  NOT catch SQLAlchemy hydration (which uses __new__-based loaders),
  but the SQL hook caught the originating SELECT for those, so hydrated
  objects still appear in the log via that channel.

  user_to_group_association and organization_to_group_association are
  SQLAlchemy Table objects (not ORM classes) — no __init__ to wrap;
  SQL hook is their only channel.

Provides per-thread enable()/disable() runtime opt-out for scripts that
LEGITIMATELY read legacy tables as part of their job (migrate_to_keto's
main loop, keto_verify procedures' SQL-side enumerations). Without
opt-out their expected accesses would drown the signal from real
unmigrated readers.

Stays in the codebase post-9.5 as a debugging tool. Default-off via the
ini flag. Re-enable any time for re-investigation.

Analyzer: see lingvodoc/scripts/analyze_legacy_access_log.py for
processing the captured log entries (dedupe by caller frame; diff
against the Chunk 7.9 grep catalog; emit new-caller list for review).

LOG ROTATION CAVEAT: poison_log entries can be voluminous (multi-line
stack traces per access). With pyramid's default filelog handler
(16 MB × 8 backups = 144 MB cap), a long test-suite run will rotate
out early entries. Two mitigations:
1. For analysis, prefer reading the pserve's stdout-redirect file
   (e.g. the `> /tmp/...-pserve.log` from how pserve was launched);
   that's the console-handler output, no rotation.
2. For longer-term runs, bump the filelog handler's args in
   development.ini to e.g. (path, 'a', 67108864, 32) = 64 MB × 32 = 2 GB.
   See reference/parallel_stack_isolation.md for the same guidance
   applied to other long-running test scenarios.

See plans/2026_04_14_keto_permissions/plan.md Chunk 9.5 + rationale.md
"Chunk 9.5 — non-destructive logging vs destructive poisoning" for the
full design + decision rationale.
"""

import logging
import re
import threading
import traceback

from sqlalchemy import event
from sqlalchemy.engine import Engine

log = logging.getLogger('keto-9.5-poison')

# Legacy table names that Chunk 12 will DROP. The 4 tables listed in
# alembic/versions/drafts/k4t0_drop_legacy_perm.py. Word-boundary regex
# avoids false matches on substrings (e.g. "alembic_version" doesn't
# contain "basegroup"). The "group" pattern is quoted because Postgres
# requires quoting (SQL reserved word).
LEGACY_TABLES_RE = re.compile(
    r'\b(basegroup|"group"|user_to_group_association|organization_to_group_association)\b',
    re.IGNORECASE,
)

# Per-thread enable/disable flag. Pserve workers are typically single-
# threaded (waitress) but per-thread keeps disable() correctly scoped
# even if a script runs concurrent threads. Default enabled.
_local = threading.local()


def _is_enabled():
    return getattr(_local, 'enabled', True)


def disable():
    """Suppress legacy-table-access logging on the current thread.

    Use to wrap legitimate reads (migrate_to_keto's main loop,
    keto_verify procedures' SQL-side enumerations) so their expected
    accesses don't drown the signal from real unmigrated readers.
    Must be paired with enable() — context-manager idiom not provided
    because the legitimate-readers are bounded scripts where explicit
    paired calls are clearer.
    """
    _local.enabled = False


def enable():
    """Re-enable logging on the current thread (paired with disable())."""
    _local.enabled = True


def _log_sql(conn, cursor, statement, params, context, executemany):
    if not _is_enabled():
        return
    if LEGACY_TABLES_RE.search(statement):
        # Truncate statement for log readability; full statement in
        # context if needed for deep diagnosis. Stack trace skips this
        # frame and the SQLAlchemy event-dispatch frame above it; the
        # remaining top frame is the actual caller.
        log.warning(
            '[keto-9.5] sql=%s | stack=%s',
            statement[:300].replace('\n', ' '),
            ''.join(traceback.format_stack()[:-2]))


def _wrap_class_init(cls, name):
    """Replace cls.__init__ with a logging wrapper. Idempotent (won't
    double-wrap if called twice — relies on a sentinel attribute)."""
    if getattr(cls, '_poison_log_wrapped', False):
        return
    original_init = cls.__init__

    def wrapped(self, *args, **kwargs):
        if _is_enabled():
            log.warning(
                '[keto-9.5] cls=%s args=%r kwargs=%r | stack=%s',
                name, args, kwargs,
                ''.join(traceback.format_stack()[:-1]))
        return original_init(self, *args, **kwargs)

    cls.__init__ = wrapped
    cls._poison_log_wrapped = True


def install():
    """Install both hooks. Idempotent (safe to call multiple times).

    Called from lingvodoc/__init__.py when [keto] log_legacy_table_access
    is true. Logs an installation marker to make the activation visible
    in pserve startup logs.
    """
    if not getattr(install, '_done', False):
        # SQL hook (covers all 4 legacy tables).
        event.listen(Engine, 'before_cursor_execute', _log_sql)

        # Class-init hooks (covers BaseGroup, Group; the two association
        # Tables don't have classes).
        from lingvodoc.models import BaseGroup, Group
        _wrap_class_init(BaseGroup, 'BaseGroup')
        _wrap_class_init(Group, 'Group')

        install._done = True
        log.warning(
            '[keto-9.5] poison_log installed: SQL hook + BaseGroup/Group __init__ wrappers')
