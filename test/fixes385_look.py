#!/usr/bin/env python3
"""1.10.385: the Spectro look (from acme's Spectro UI kit) beside the Classic
one, which stays the default and stays exactly as it was.

    ./test/fixes385_look.py
"""
import json
import re
import subprocess
import sys
import tempfile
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


LOOKS = ROOT / 'web' / 'looks' / 'spectro'
page = (ROOT / 'web' / 'index.php').read_text()

print('The look\'s files')
r = subprocess.run([sys.executable, str(ROOT / 'tools' / 'look_build.py'), '--check'],
                   capture_output=True, text=True)
ok('page.css is as the page\'s own rules make it (tools/look_build.py --check)',
   (r.returncode, r.stdout.strip()), (0, 'page.css: as the page\'s rules make it'))
for name in ('theme.css', 'page.css', 'look.css'):
    css = re.sub(r'/\*.*?\*/', '', (LOOKS / name).read_text(), flags=re.S)
    bare = re.sub(r'url\([^)]*\)', '', css)
    ok('%s: no colour written out, only the tokens' % name,
       re.findall(r'#[0-9a-fA-F]{3,8}\b|\brgba?\(', bare), [])
    sels = re.findall(r'(?:^|})\s*([^{}@]+?)\s*\{', css)
    loose = [s for s in sels if s.strip() and not s.strip().startswith(('from', 'to'))
             and 'html[data-look="spectro"]' not in s and ':root[data-look="spectro"]' not in s]
    ok('%s: every rule only under data-look="spectro"' % name, loose, [])
css = (LOOKS / 'page.css').read_text()
ok('the type on the look\'s scale', sorted({int(x) for x in re.findall(
    r'font(?:-size)?:[^;]*?\b(\d+)px', css)} - {10, 12, 13, 16, 19, 22, 27, 32, 40, 48}), [])
ok('no capitals made of words', 'uppercase' in css, False)
ok('the faces are here, nothing fetched from elsewhere',
   [(ROOT / 'web' / 'fonts' / f).is_file() for f in ('zalando-sans.woff2', 'roboto-mono.woff2')]
   + ['http' in (LOOKS / 'theme.css').read_text().split('*/', 1)[1]], [True, True, False])

print('The page')
ok('the look\'s stylesheets only when the look is Spectro, after the page\'s own rules',
   page.index("<?php if ($spectro): /* after the page's own rules") > page.index("</style>")
   and "isemon_look_css('theme.css')" in page)
ok('<html> says the look only when it is Spectro',
   '<?php if ($spectro): ?> data-look="spectro" data-theme="<?= h($look[\'theme\']) ?>"<?php endif; ?>'
   in page)
ok('the Classic look\'s browser colour as it was', '<meta name="theme-color" content="#0d1117">' in page)
ok('the pictures of each look are left out of the Spectro copy',
   page.count('/* look-build: off') == 2 and 'lk-prev' not in css)

# The choosing itself, in PHP, as the page runs it.
i = page.index('const ISEMON_LOOKS')
j = page.index('/** Where one of the Spectro look')
fn = page[i:j]
probe = fn + r'''
$cases = [
  [null, null, []],
  [null, ['ui_look' => 'spectro', 'ui_theme' => 'light'], []],
  [['prefs' => ['look' => 'classic']], ['ui_look' => 'spectro', 'ui_theme' => 'light'], []],
  [['prefs' => ['look' => 'spectro', 'theme' => 'system']], null, []],
  [['prefs' => (object) []], ['ui_look' => 'spectro'], []],
  [['prefs' => ['look' => 'neon']], ['ui_look' => 'nope'], []],
  [null, null, ['isemon_look' => 'spectro', 'isemon_theme' => 'light']],
  [['prefs' => []], null, ['isemon_look' => 'spectro']],
];
$out = [];
foreach ($cases as $c) { $_COOKIE = $c[2]; $p = isemon_look_pick($c[0], $c[1]); $out[] = $p['look'] . '/' . $p['theme']; }
$out[] = json_encode(isemon_look_own(['prefs' => (object) []]));
echo json_encode($out);
'''
r = subprocess.run(['php', '-r', probe], capture_output=True, text=True)
try:
    got = json.loads(r.stdout)
except ValueError:
    got = r.stdout + r.stderr
ok('who decides: the person, then this browser (signed out only), then the server, then Classic',
   got, ['classic/dark', 'spectro/light', 'classic/light', 'spectro/system', 'spectro/dark',
         'classic/dark', 'spectro/light', 'classic/dark',
         '{"look":"","theme":""}'])

print('The daemon')
ok('Classic and dark unless chosen', (isemon.DEFAULTS['ui_look'], isemon.DEFAULTS['ui_theme']),
   ('classic', 'dark'))
ok('only a look there is', (isemon.check_setting('ui_look', 'spectro'),
                            isemon.check_setting('ui_theme', 'system')), ('spectro', 'system'))
try:
    isemon.check_setting('ui_look', 'neon')
    said = 'taken'
except Exception:                                    # noqa: BLE001
    said = 'refused'
ok('...anything else refused', said, 'refused')
folder = Path(tempfile.mkdtemp(prefix='isemon-385-'))
for k, v in dict(STATE_DIR=folder, DB_FILE=folder / 'c.db', BACKUP_DIR=folder / 'b',
                 DUMP_DIR=folder / 'd', RUN_DIR=folder, LOG_DIR=folder,
                 CONFIG_FILE=folder / 'config.json', _LOG_PATH=folder / 'c.log',
                 TOKEN_FILE=folder / 'tok').items():
    setattr(isemon, k, v)
isemon.CONFIG.clear()
isemon.CONFIG.update(isemon.DEFAULTS)
isemon.CONFIG.update({'geo': 0, 'mikrotik1': 0})
store = isemon.Storage(isemon.DB_FILE)
ok('one\'s own, kept with the account',
   store.put_user_prefs('jnovak', {'look': 'spectro', 'theme': 'light'}),
   {'look': 'spectro', 'theme': 'light'})
ok('...and "as the server" again', store.put_user_prefs('jnovak', {'look': '', 'theme': ''}), {})
daemon = isemon.Daemon(store)
s = daemon.status()
ok('the page is told the server\'s', (s.get('ui_look'), s.get('ui_theme')), ('classic', 'dark'))

print('Installing')
inst = (ROOT / 'install.sh').read_text()
ok('install.sh puts the look and its faces beside the page, both ways',
   inst.count('for extra in looks fonts; do') == 2)

print('\n%d ok, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
