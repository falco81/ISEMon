#!/usr/bin/env python3
"""1.10.389: what acme sent, erased from Settings -> The acme logs.

The erasing was there (Settings -> The database, the group `acmelog`) but
under a name nobody looking for acme would find. Now the group is named as the
others are, and the acme logs' own page has a card with how much is kept and a
button that erases it - the same erasing, a copy of the database first.

    python3 test/fixes389_acmeerase.py
"""
import re
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import isemon                                        # noqa: E402

PASS = FAIL = 0


def ok(what, got, want=True):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print('  ok    %s' % what)
    else:
        FAIL += 1
        print('  FAIL  %s\n          got  %r\n          want %r' % (what, got, want))


folder = Path(tempfile.mkdtemp(prefix='isemon-389-'))
for k, v in dict(STATE_DIR=folder, DB_FILE=folder / 'd.db', BACKUP_DIR=folder / 'b',
                 DUMP_DIR=folder / 'd', RUN_DIR=folder, LOG_DIR=folder,
                 _LOG_PATH=folder / 'd.log').items():
    setattr(isemon, k, v)
isemon.CONFIG.clear()
isemon.CONFIG.update(isemon.DEFAULTS)
store = isemon.Storage(isemon.DB_FILE)

print('The group')
g = isemon.Storage.ERASABLE['acmelog']
ok('named as the other logs\' records are', g['name'], 'the records read from the acme logs')
ok('every table of acme\'s', sorted(g['tables']), ['acme_events', 'acme_jobs', 'acme_sync'])
ok('...and what it synced', g.get('meta'), ['acme_syncs'])
ok('...and where its logs were read up to', g.get('reread'), ('acmelog',))
made = set(re.findall(r'CREATE TABLE IF NOT EXISTS (acme_\w+)', (ROOT / 'isemon.py').read_text()))
ok('no table of acme\'s left out', made - set(g['tables']), set())

print('\nErased')
now = time.time()
with store.db_write() as db:
    for n in range(5):
        db.execute('INSERT INTO acme_events (ts) VALUES (?)', (now - n,))
        db.execute('INSERT INTO acme_jobs (ts) VALUES (?)', (now - n,))
    db.execute("INSERT INTO acme_sync (host, object, okey, ts) VALUES ('a', 'cert', 'x', ?)", (now,))
store.set_meta('acme_syncs', '{"a": {}}')
store.set_meta('failed_kept_for_the_test', 'yes')
rows = [x for x in store.erasable() if x['key'] == 'acmelog'][0]['rows']
ok('counted', rows, 11)
store.erase(['acmelog'])
ok('acme\'s rows gone', [store.rows_in(t) for t in ('acme_events', 'acme_jobs', 'acme_sync')],
   [0, 0, 0])
ok('...what it synced gone', store.get_meta('acme_syncs') or '', '')
ok('...nothing else touched', store.get_meta('failed_kept_for_the_test'), 'yes')

print('\nThe page')
page = (ROOT / 'web' / 'index.php').read_text()
ok('a card on the acme logs\' page', '<div class="card full wr" id="acmedata-card">' in page)
ok('...drawn when the pane is opened',
   "if (name === 'acmelog' && typeof loadAcmeData === 'function') loadAcmeData();" in page)
ok('...erasing that group, a copy first',
   "api('db-erase', {groups: ['acmelog'], tidy: true, copy: true})" in page)
ok('...asked first', "confirmThen('Erase what acme sent?'" in page)
ok('...a full administrator\'s', 'b.disabled = !ADMIN || !g.rows;' in page)

print('\n%d ok, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
