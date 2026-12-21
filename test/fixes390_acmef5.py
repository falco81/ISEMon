#!/usr/bin/env python3
"""1.10.390: the acme tab, opened straight at #acmelog (F5), reads its records.

The page is several <script> blocks. The one that shows the tab the address
names runs before the block that holds loadAcmeLog, so `typeof loadAcmeLog`
was not yet a function and nothing was asked: "Reading..." for good. The last
block now asks once everything is read, unless it was asked already.

    python3 test/fixes390_acmef5.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PASS = FAIL = 0


def ok(what, got, want=True):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print('  ok    %s' % what)
    else:
        FAIL += 1
        print('  FAIL  %s\n          got  %r\n          want %r' % (what, got, want))


page = (ROOT / 'web' / 'index.php').read_text(encoding='utf-8')
boot = page.index('(function boot() {')
defined = page.index('\nfunction loadAcmeLog(')
late = "if (typeof TAB !== 'undefined' && TAB === 'acmelog' && !AM.asked) loadAcmeLog();"
print('The acme tab')
ok('its code comes after the page is shown (why it was missed)', defined > boot)
ok('asked once every block is read', late in page)
ok('...in the page\'s last block', page.index(late) > defined
   and '<script' not in page[page.index(late):])
ok('...not twice: loadAcmeLog marks that it asked',
   'AM.asked = Date.now();' in page[defined:defined + 400])
ok('Before Windows Server 2025 drawn again the same way',
   "TAB === 'windows' && WPAGE_SHOWN === 'ad25') winShowPage('ad25');" in page)
print('\n%d ok, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
