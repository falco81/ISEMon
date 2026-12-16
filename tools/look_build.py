#!/usr/bin/env python3
"""look_build.py - the Spectro look's copy of the page's own rules (isemon 1.10.385).

    tools/look_build.py            write web/looks/spectro/page.css
    tools/look_build.py --check    say whether it is as the page's rules make it

The page's stylesheet is the <style> blocks of web/index.php - the Classic look,
which is never changed for the sake of another. The Spectro look (from acme's
Spectro UI kit) is its tokens (web/looks/spectro/theme.css), this file, and a
few rules of its own (web/looks/spectro/look.css).

This file is made, never written by hand: every rule of the page that says
anything about colour, type or corners is said again here, in the same order,
with what it says put in the look's terms -

  * a colour written out (#58a6ff, rgba(88,166,255,.12)) as the token it is
    (var(--info), color-mix(in oklch, var(--info) 12%, transparent)); white or
    black laid over something as the text or the shadow colour, so that a light
    page darkens where a dark one lightens;
  * a face as the look's own (var(--face), var(--mono));
  * a size of type and a corner onto the look's scale (10 12 13 16 19 22 27 32
    40 48 px; 4 6 12 999 px);
  * capitals left as written (no text-transform: uppercase).

Each rule is under :where(html[data-look="spectro"]), which weighs nothing: the
copy has exactly the weight of the rule it copies, and coming after the page's
own it takes over property by property in the very order the page's rules
cascade in. Without data-look="spectro" on <html> none of it applies.

A change to the page's rules is one run of this; the tests run --check, so the
two cannot drift apart. Nothing here is fetched or run from elsewhere.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PAGE = os.path.join(ROOT, 'web', 'index.php')
OUT = os.path.join(ROOT, 'web', 'looks', 'spectro', 'page.css')

SCOPE = ':where(html[data-look="spectro"])'

# The Classic palette, colour by colour, as the look's tokens.
HEX = {
    '0d1117': 'var(--bg)', '0a0e14': 'var(--bg)', '0a0d12': 'var(--bg)',
    '11161d': 'var(--bg)',
    '161b22': 'var(--panel)', '191f28': 'var(--panel)',
    '1c222b': 'var(--panel2)',
    '262c37': 'var(--line)', '30363d': 'var(--border-strong)', '3a4352': 'var(--border-strong)',
    '3a4354': 'var(--border-strong)',
    'e6e9ef': 'var(--tx)', 'c9d1d9': 'var(--tx)', 'ffffe1': 'var(--surface-front)',
    '8b94a3': 'var(--tx-dim)', '999': 'var(--tx-dim)', '999999': 'var(--tx-dim)',
    '5b6472': 'var(--tx-mut)', '6e7681': 'var(--tx-mut)',
    '3fb950': 'var(--ok)',
    'd29922': 'var(--warn)', 'f0b429': 'var(--warn)', '1b1300': 'var(--on-solid)',
    'f85149': 'var(--crit)', 'ff7b72': 'var(--crit)', 'a25': 'var(--crit)', 'aa2255': 'var(--crit)',
    '58a6ff': 'var(--info)', '79c0ff': 'var(--info)', '7cc4ff': 'var(--info)',
    '39c5cf': 'var(--cat-teal)',
    '1f6feb': 'var(--accent)', '388bfd': 'var(--accent)', '4c8dff': 'var(--accent)',
    'a371f7': 'var(--violet)',
    'f0883e': 'var(--load)', 'b37a3c': 'var(--cat-brown)', '6b5640': 'var(--cat-brown)',
    '222': 'var(--tx)', '222222': 'var(--tx)',
}
# The same as red, green and blue, for rgba() and for anything not listed.
NAMED = {
    (13, 17, 23): 'var(--bg)', (2, 4, 8): 'var(--shadow)', (3, 6, 11): 'var(--shadow)',
    (5, 8, 12): 'var(--shadow)', (0, 0, 0): 'var(--shadow)',
    (22, 27, 34): 'var(--panel)', (28, 34, 43): 'var(--panel2)',
    (38, 44, 55): 'var(--line)', (48, 54, 61): 'var(--border-strong)',
    (255, 255, 255): 'var(--tx)', (230, 233, 239): 'var(--tx)',
    (139, 148, 163): 'var(--tx-dim)', (127, 127, 127): 'var(--tx-dim)',
    (91, 100, 114): 'var(--tx-mut)',
    (63, 185, 80): 'var(--ok)', (210, 153, 34): 'var(--warn)', (255, 170, 0): 'var(--warn)',
    (248, 81, 73): 'var(--crit)', (88, 166, 255): 'var(--info)', (31, 111, 235): 'var(--accent)',
    (163, 113, 247): 'var(--violet)', (240, 136, 62): 'var(--load)',
}

TYPE_SCALE = (10, 12, 13, 16, 19, 22, 27, 32, 40, 48)
RADII = (0, 4, 6, 12, 999)

# What a rule says that this look has a say in.
# Whole families, each with its shorthand and every longhand of it: a copy of
# `background: X` puts background-repeat back to its first value, and a later
# rule's `background-repeat: no-repeat` has to come after it in the copy too,
# or the arrow of every <select> was drawn across the whole box.
COLOURED = re.compile(r'^(color|background(-[\w-]+)?|border(-[\w-]+)?|outline(-[\w-]+)?|'
                      r'box-shadow|text-shadow|fill|stroke|caret-color|accent-color|'
                      r'text-decoration(-[\w-]+)?|column-rule(-[\w-]+)?|scrollbar-color|'
                      r'--[\w-]+)$')
CORNER = re.compile(r'^border(-(top|bottom)-(left|right)|-(start|end)-(start|end))?-radius$')
FONT_REST = re.compile(r'^(font-(weight|style|stretch|variant[\w-]*|feature-settings|'
                       r'variation-settings|kerning|optical-sizing|synthesis[\w-]*)|line-height)$')


def strip_comments(css):
    # A stretch between `/* look-build: off ... */` and `/* look-build: on */`
    # is the Classic look's alone: the pictures of each look on the
    # Appearance pane, which show that look's colours whatever the page is in.
    css = re.sub(r'/\*\s*look-build:\s*off.*?/\*\s*look-build:\s*on\s*\*/', '', css,
                 flags=re.S)
    return re.sub(r'/\*.*?\*/', '', css, flags=re.S)


def blocks(page):
    """The page's <style> blocks, in order, with whether each is in the head."""
    out = []
    head_end = page.find('</head>')
    for m in re.finditer(r'<style[^>]*>(.*?)</style>', page, re.S):
        out.append((strip_comments(m.group(1)), m.start() < head_end))
    return out


def parse(css):
    """[('rule', selectors, body) | ('at', prelude, children) | ('skip', text)]"""
    items, at = [], 0
    n = len(css)
    while at < n:
        open_ = css.find('{', at)
        if open_ < 0:
            break
        prelude = css[at:open_].strip()
        depth, j = 1, open_ + 1
        while j < n and depth:
            if css[j] == '{':
                depth += 1
            elif css[j] == '}':
                depth -= 1
            j += 1
        inner = css[open_ + 1:j - 1]
        if prelude.startswith('@'):
            word = prelude.split(None, 1)[0].lower()
            if word in ('@media', '@supports', '@container', '@layer') and '{' in inner:
                items.append(('at', prelude, parse(inner)))
            elif word in ('@media', '@supports'):
                items.append(('at', prelude, parse(inner)))
            else:
                items.append(('skip', prelude))
        elif prelude:
            items.append(('rule', prelude, inner))
        at = j
    return items


def split_top(text, sep):
    """Split on `sep` where it is not inside brackets or quotes."""
    out, depth, quote, cur = [], 0, '', []
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = ''
            continue
        if ch in '"\'':
            quote = ch
        elif ch in '([':
            depth += 1
        elif ch in ')]':
            depth -= 1
        if ch == sep and depth == 0:
            out.append(''.join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append(''.join(cur))
    return out


def alpha_mix(token, alpha):
    pct = round(float(alpha) * 100, 1)
    pct = int(pct) if pct == int(pct) else pct
    if pct >= 100:
        return token
    return 'color-mix(in oklch, %s %s%%, transparent)' % (token, pct)


def nearest(rgb):
    if rgb in NAMED:
        return NAMED[rgb]
    best = min(NAMED, key=lambda k: sum((a - b) ** 2 for a, b in zip(k, rgb)))
    return NAMED[best]


def hex_token(h):
    h = h.lower()
    alpha = None
    if len(h) in (4, 8):
        h, a = (h[:3], h[3]) if len(h) == 4 else (h[:6], h[6:])
        alpha = int(a * (2 if len(a) == 1 else 1), 16) / 255.0
    if h == 'fff' or h == 'ffffff':
        token = 'var(--sheen-text)'
    elif h == '000' or h == '000000':
        token = 'var(--shadow)'
    elif h in HEX:
        token = HEX[h]
    else:
        full = h if len(h) == 6 else ''.join(c * 2 for c in h)
        token = nearest(tuple(int(full[i:i + 2], 16) for i in (0, 2, 4)))
    return alpha_mix(token, alpha) if alpha is not None else token


def colours(value, prop):
    """The value with every colour written out put in tokens; and whether any was."""
    hit = [False]

    def one_hex(m):
        hit[0] = True
        t = hex_token(m.group(1))
        return t

    def one_rgb(m):
        hit[0] = True
        parts = [p.strip() for p in m.group(1).split(',')]
        rgb = tuple(int(float(p)) for p in parts[:3])
        token = nearest(rgb)
        if len(parts) > 3:
            return alpha_mix(token, parts[3])
        return token

    out = re.sub(r'#([0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})\b', one_hex, value)
    out = re.sub(r'rgba?\(\s*([0-9.]+\s*,\s*[0-9.]+\s*,\s*[0-9.]+(?:\s*,\s*[0-9.]+)?)\s*\)',
                 one_rgb, out)
    # White as a colour is the text on something solid where it is text, and
    # the text colour laid over something where it is a light.
    if prop == 'color' or prop.endswith('-color') and prop.startswith('text'):
        out = out.replace('var(--sheen-text)', 'var(--on-solid)')
    else:
        out = out.replace('var(--sheen-text)', 'var(--tx)')
    if re.search(r'\b(white|black)\b', out):
        hit[0] = True
        out = re.sub(r'\bwhite\b', 'var(--on-solid)' if prop == 'color' else 'var(--tx)', out)
        out = re.sub(r'\bblack\b', 'var(--shadow)', out)
    return out, hit[0]


def snap(px, scale):
    return min(scale, key=lambda s: (abs(s - px), s))


def face(value):
    low = value.lower()
    if 'monospace' in low or 'sfmono' in low or 'menlo' in low or 'consolas' in low:
        return 'var(--mono)'
    if 'apple-system' in low or 'segoe' in low or 'system-ui' in low or 'sans-serif' in low:
        return 'var(--face)'
    return None


def sizes(value):
    def one(m):
        return '%dpx' % snap(float(m.group(1)), TYPE_SCALE)
    return re.sub(r'(?<![\w.-])([0-9]*\.?[0-9]+)px', one, value)


def corners(value):
    def one(m):
        return '%dpx' % snap(float(m.group(1)), RADII)
    return re.sub(r'(?<![\w.-])([0-9]*\.?[0-9]+)px', one, value)


def declarations(body):
    out = []
    for part in split_top(body, ';'):
        part = part.strip()
        if not part or ':' not in part:
            continue
        prop, value = part.split(':', 1)
        out.append((prop.strip(), value.strip()))
    return out


def restate(prop, value, uppercase_rule):
    """The declaration in the look's terms, or None where the look has no say."""
    low = prop.lower()
    if low.startswith('--') and low in ('--r',):
        return None
    if CORNER.match(low):
        return corners(value)
    if COLOURED.match(low):
        new, _hit = colours(value, low)
        return new
    if FONT_REST.match(low):
        return value
    if low == 'font-family':
        return face(value) or value
    if low == 'font':
        # `font: 15px/1.5 -apple-system, ...` - the size onto the scale, the face the look's.
        m = re.match(r'^(.*?)(\d*\.?\d+px)(/\S+)?\s+(.*)$', value)
        if m:
            fam = face(m.group(4))
            return '%s%s%s %s' % (m.group(1), sizes(m.group(2)), m.group(3) or '',
                                  fam or m.group(4))
        return value
    if low == 'font-size':
        return sizes(value)
    if low == 'text-transform':
        return 'none' if 'uppercase' in value.lower() else value
    if low == 'letter-spacing':
        return 'normal' if uppercase_rule else value
    return None


def scoped(selectors, in_head):
    out = []
    for sel in split_top(selectors, ','):
        sel = sel.strip()
        if not sel:
            continue
        if not in_head:
            # A rule further down the page comes after this file and outweighs
            # a copy of equal weight; its copy is given the weight of the scope.
            pre = 'html[data-look="spectro"]'
        else:
            pre = SCOPE
        if sel.startswith(':root'):
            out.append(sel.replace(':root', pre if pre != SCOPE else
                                   ':where(html[data-look="spectro"])', 1))
        elif re.match(r'^html\b', sel):
            out.append(('html[data-look="spectro"]' if pre != SCOPE else
                        ':where(html[data-look="spectro"])') + sel[4:])
        else:
            out.append(pre + ' ' + sel)
    return ',\n'.join(out)


def render(items, in_head, depth=0):
    pad = '  ' * depth
    out = []
    for item in items:
        if item[0] == 'skip':
            continue
        if item[0] == 'at':
            if 'print' in item[1].lower():
                continue                  # paper stays white, as the page has it
            inner = render(item[2], in_head, depth + 1)
            if inner:
                out.append('%s%s {\n%s\n%s}' % (pad, item[1], inner, pad))
            continue
        _kind, selectors, body = item
        decls = declarations(body)
        uppercase = any(p.lower() == 'text-transform' and 'uppercase' in v.lower()
                        for p, v in decls)
        said = []
        for prop, value in decls:
            if prop.lower() in ('--bg', '--panel', '--panel2', '--line', '--tx', '--tx-dim',
                                '--tx-mut', '--ok', '--warn', '--crit', '--info', '--accent',
                                '--violet', '--load', '--ok-bg', '--warn-bg', '--crit-bg',
                                '--info-bg', '--violet-bg', '--r', '--face', '--mono'):
                continue                  # the tokens' own, in theme.css
            new = restate(prop, value, uppercase)
            if new is None:
                continue
            said.append('%s  %s: %s;' % (pad, prop, new))
        if said:
            out.append('%s%s {\n%s\n%s}' % (pad, scoped(selectors, in_head).replace(
                '\n', '\n' + pad), '\n'.join(said), pad))
    return '\n'.join(out)


def build():
    with open(PAGE, encoding='utf-8') as f:
        page = f.read()
    parts = ['/* page.css - the page\'s own rules in the Spectro look. MADE by\n'
             '   tools/look_build.py from the <style> blocks of web/index.php: not to be\n'
             '   edited by hand (see that file). Nothing here applies without\n'
             '   data-look="spectro" on <html>. */']
    for css, in_head in blocks(page):
        text = render(parse(css), in_head)
        if text:
            parts.append(text)
    return '\n\n'.join(parts) + '\n'


def main():
    made = build()
    if '--check' in sys.argv[1:]:
        try:
            with open(OUT, encoding='utf-8') as f:
                have = f.read()
        except OSError:
            have = ''
        if have != made:
            print('web/looks/spectro/page.css is not as the page\'s rules make it: '
                  'run tools/look_build.py')
            return 1
        print('page.css: as the page\'s rules make it')
        return 0
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, 'w', encoding='utf-8') as f:
        f.write(made)
    print('page.css: %d bytes, %d rules' % (len(made), made.count('{')))
    return 0


if __name__ == '__main__':
    sys.exit(main())
