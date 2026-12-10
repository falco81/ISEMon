#!/usr/bin/env python3
"""1.10.384: totpcgi's "pincodes file not found!" is a code not typed - the
password typed again, a code of the wrong length - not an account with
nothing enrolled, which is otp's own different sentence. Said so from now
on, and the refusals already kept say so after one repair.

    ./test/fixes384_otp.py
"""
import json
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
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


NEW = 'not a code: a password, or the wrong length, was typed'
ok('the words', isemon.otp_words('pincodes file not found!'), NEW)
ok('...and otp\'s own "nothing enrolled" stays what it is',
   isemon.otp_words('No token is enrolled for this account'),
   'this account has nothing enrolled here')

folder = Path(tempfile.mkdtemp(prefix='isemon-384-'))
for k, v in dict(STATE_DIR=folder, DB_FILE=folder / 'c.db', BACKUP_DIR=folder / 'b',
                 DUMP_DIR=folder / 'd', RUN_DIR=folder, LOG_DIR=folder,
                 CONFIG_FILE=folder / 'config.json', _LOG_PATH=folder / 'c.log',
                 TOKEN_FILE=folder / 'tok').items():
    setattr(isemon, k, v)
isemon.CONFIG.clear()
isemon.CONFIG.update(isemon.DEFAULTS)
isemon.CONFIG.update({'geo': 0, 'mikrotik1': 0})
store = isemon.Storage(isemon.DB_FILE)
now = time.time()
OLD = 'this account has nothing enrolled here'
for session, said in (('p1', 'pincodes file not found!'),
                      ('p2', 'No token is enrolled for this account')):
    store.add_failed({'session': session, 'ts': now - 60, 'ip': '', 'username': 'x',
                      'kind': 'otp', 'reason': OLD, 'server': 'otp2'})
    with store.db_write() as db:
        db.execute('UPDATE failed SET detail = ? WHERE session = ?',
                   (store.pack_detail(json.dumps({'What it said': [said]}))
                    if hasattr(store, 'pack_detail') else json.dumps({'What it said': [said]}),
                    session))
with store.db_write() as db:
    db.execute("DELETE FROM meta WHERE key = 'mended_otp_pincodes'")
ok('one repair', store.mend_otp_pincodes(), 1)
got = {r['session']: r['reason'] for r in store.db.execute(
    "SELECT session, reason FROM failed WHERE kind = 'otp'")}
ok('...the refusal the server said "pincodes" of now says a code was not typed',
   got, {'p1': NEW, 'p2': OLD})
ok('...and once only', store.mend_otp_pincodes(), 0)
page = (ROOT / 'web' / 'index.php').read_text()
ok('the page says it too, and why',
   "'pincodes file not found!': ['not a code: a password, or the wrong length', 'warn']," in page
   and 'most often the directory password typed' in page)

print('\n%d ok, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
