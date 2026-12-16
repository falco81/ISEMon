# The look of the pages: Classic and Spectro

isemon 1.10.385 has two looks:

- **Classic** is how the pages have always looked. It is the default, and
  without any setting the page is exactly what it was.
- **Spectro** comes from acme 1.0.195's Spectro UI kit (the Spectro design
  system). It has flat cards, the Zalando Sans and Roboto Mono faces and no
  capitals made of words. Its colours are dark, light, or *as the device* is
  set, and the last follows the device as it changes, without the page being
  opened again.

Everything works the same in both: only the look differs.

## Choosing it

| Who | Where | What |
|---|---|---|
| everybody | Settings → **Appearance** → *For everybody* (a full admin), or `isemon --set ui_look=spectro` / `isemon --set ui_theme=light` | the settings `ui_look` (`classic`, `spectro`) and `ui_theme` (`dark`, `light`, `system`) |
| oneself | Settings → Appearance → *For you alone*, or **Your account** → Appearance | kept with the account (its choices `look`, `theme`); *As the server* follows the setting |

The page is drawn in the look chosen in this order:

1. the choice of the person signed in;
2. with nobody signed in (the sign-in page), the cookies this browser was
   given at the last sign-in (`isemon_look`, `isemon_theme`);
3. the server's setting;
4. otherwise Classic, dark.

The look and the colours are each decided on their own: a person may choose
Spectro and leave its colours to the server. The Classic look is always dark.

## How it is made

The Classic look's rules are the `<style>` blocks of `web/index.php`, and the
Spectro look never changes them. Spectro is three stylesheets in
`web/looks/spectro/`, linked after those blocks and only when the look is
Spectro:

| File | What |
|---|---|
| `theme.css` | the tokens: every colour as `light-dark(light, dark)` in OKLCH, the faces, the type scale (10 12 13 16 19 22 27 32 px), the radii (4 6 12 999 px), the depth. At the end they are given the names the page's rules have always used (`--bg`, `--panel`, `--tx`, `--ok`...). |
| `page.css` | **made, never edited**: `tools/look_build.py` says every rule of the page about colour, type or corners again, with colours written out as tokens, faces as the look's, sizes and corners on its scale, and no `uppercase`. |
| `look.css` | the look's own few rules: cards, fields, buttons and popups as the kit has them. It changes only surfaces, lines, depth and type, never a size or a place on the page. |

The faces are in `web/fonts/` and are served by this server. Zalando Sans is
under the SIL Open Font License 1.1 and Roboto Mono under the Apache License
2.0 (see `web/fonts/README.md`). Nothing is fetched from elsewhere, so the
page's `font-src 'self'` is enough.

Every rule of the three is under `html[data-look="spectro"]`. The page's
`<html>` carries `data-look` and `data-theme` only in the Spectro look. In
`page.css` and `look.css` the scope is `:where(...)`, which adds no weight:
each copy weighs what the rule it copies weighs, and coming after the page's
rules it takes over property by property, in the order the page's own rules
cascade in. A rule further down the page than its stylesheets, in a `<style>`
inside the body, is copied with the scope's weight instead.

### A change to the page's rules

Run `tools/look_build.py` after changing any `<style>` of `web/index.php`.
`tools/look_build.py --check` says whether `page.css` is as the rules make it,
and `test/fixes385_look.py` runs that check, so the two cannot drift apart. A
stretch of the page's rules that is the Classic look's alone sits between
`/* look-build: off ... */` and `/* look-build: on */`. The pictures of each
look on the Appearance pane are such a stretch: they show their look's own
colours, whatever the page is drawn in.
