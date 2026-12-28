#!/usr/bin/env python3
"""1.10.391: "tune it" not asked for where tuning has nothing more to give.

A VM given 1.7 GB of memory, PostgreSQL left at 128 MB for a database of
6 GB: the database page said in red that the indexes do not fit and offered
Tune it; tuning said every setting was right - the machine cannot give more,
the system and isemon need the rest. The page now says that, and what would
help: more memory.

    python3 test/fixes391_dbcache.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import isemon                                        # noqa: E402

PASS = FAIL = 0
GB, MB = isemon.TUNE_GB, isemon.TUNE_MB


def ok(what, got, want=True):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print('  ok    %s' % what)
    else:
        FAIL += 1
        print('  FAIL  %s\n          got  %r\n          want %r' % (what, got, want))


def plan_want(engine, ram):
    m = {'ram': ram, 'cpus': 2, 'disk': 'ssd'}
    plan = (isemon.tune_plan_pg if engine == 'postgres' else isemon.tune_plan_maria)(m, {})
    name = 'shared_buffers' if engine == 'postgres' else 'innodb_buffer_pool_size'
    return [r['want'] for r in plan if r['name'] == name][0]


print('The same sums as the tuning')
for engine in ('postgres', 'maria'):
    for ram in (int(1.7 * GB), 2 * GB, 3 * GB, 4 * GB, int(4.5 * GB), 8 * GB, 16 * GB, 64 * GB,
                256 * GB):
        ok('%s, %.1f GB' % (engine, ram / GB), isemon.tune_cache_want(engine, ram),
           plan_want(engine, ram))
ok('PostgreSQL gets 1 GB from 5 GB of memory', isemon.tune_ram_for('postgres', GB), 5)
ok('MariaDB from 3 GB', isemon.tune_ram_for('maria', GB), 3)


class Fake(object):
    """server_cache's own sums, with the server's answers made up."""

    def __init__(self, cache, size, ram):
        self.c, self.s, self.r = cache, size, ram
        self.dialect = type('D', (), {'name': 'postgres'})()
        self.db = self

    def execute(self, *a):
        return self

    def fetchone(self):
        return {'n': self.c}

    def size(self):
        return self.s

    def server_local_kept(self):
        return self.r is not None


real_sysconf = isemon.os.sysconf


def said(cache, size, ram):
    f = Fake(cache, size, ram)
    if ram:
        isemon.os.sysconf = lambda k: 4096 if k == 'SC_PAGE_SIZE' else ram // 4096
    try:
        return isemon.Storage.server_cache(f)
    finally:
        isemon.os.sysconf = real_sysconf


print('\nThe database page')
a = said(128 * MB, 6 * GB, int(1.7 * GB))
ok('1.7 GB, 128 MB, 6 GB: not "tune it"', a['low'], False)
ok('...but the machine is too small, and how much would do', a['small'], {'need': 5})
a = said(128 * MB, 6 * GB, 16 * GB)
ok('16 GB, left as installed: "tune it", as before', (a['low'], a['small']), (True, None))
a = said(128 * MB, 6 * GB, None)
ok('the server elsewhere, its memory not known: "tune it", as before',
   (a['low'], a['small']), (True, None))
a = said(128 * MB, 2 * GB, int(1.7 * GB))
ok('a small database: nothing said', (a['low'], a['small']), (False, None))
a = said(768 * MB, 6 * GB, 4 * GB)
ok('4 GB tuned to its 768 MB: not "tune it" either', (a['low'], a['small']),
   (False, {'need': 5}))
a = said(256 * MB, 6 * GB, 4 * GB)
ok('4 GB at 256 MB: tuning would give more - "tune it"', a['low'], True)

page = (ROOT / 'web' / 'index.php').read_text(encoding='utf-8')
ok('the page says it', '} else if (cache && cache.small) {' in page)
ok('...with how much memory would do', 'bytes(cache.small.need * 1073741824)' in page)
ok('...and no Tune button there',
   'openTune' not in page[page.index('} else if (cache && cache.small) {'):
                         page.index("if (!disk.total) {", page.index('cache.small) {'))])

print('\n%d ok, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
