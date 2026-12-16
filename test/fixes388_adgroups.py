#!/usr/bin/env python3
"""1.10.388: the role from Active Directory without asking for every group.

A sign-in (password, Kerberos, certificate) and the recheck of who is signed in
worked out the role from every group somebody is in, and with nesting on that
was a search of the whole domain for the groups with them in their chain of
members - seconds in a directory of thousands of groups. Now each group a role
is given by is asked of their own entry (scope base, memberOf in chain), the
roles in their order. This holds the new answer to the old one on the same
directory, case by case, and the accounts page still gets every group, after
the sign-in.

    python3 test/fixes388_adgroups.py
"""
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'test'))
import isemon                                        # noqa: E402
import mockldap                                      # noqa: E402

PASS = FAIL = 0


def ok(what, got, want=True):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print('  ok    %s' % what)
    else:
        FAIL += 1
        print('  FAIL  %s\n          got  %r\n          want %r' % (what, got, want))


folder = tempfile.mkdtemp(prefix='isemon-388-')
for k, v in dict(STATE_DIR=Path(folder), DB_FILE=Path(folder) / 'd.db',
                 BACKUP_DIR=Path(folder) / 'b', DUMP_DIR=Path(folder) / 'd',
                 RUN_DIR=Path(folder), LOG_DIR=Path(folder),
                 _LOG_PATH=Path(folder) / 'd.log').items():
    setattr(isemon, k, v)
isemon.CONFIG.clear()
isemon.CONFIG.update(isemon.DEFAULTS)
store = isemon.Storage(isemon.DB_FILE)
daemon = isemon.Daemon(store)
port, stop = mockldap.serve()
time.sleep(0.3)

B = 'DC=corpnet,DC=loc'
G = 'OU=Groups,' + B
P = 'OU=People,' + B


def group(name, members=(), ou=G, cls='group'):
    dn = 'CN=%s,%s' % (name, ou)
    mockldap.GROUPS[dn] = {'cn': [name], 'objectClass': ['top', cls],
                           'member': list(members)}
    return dn


def person(sam, groups=(), primary=None):
    dn = 'CN=%s,%s' % (sam, P)
    mockldap.PEOPLE[dn] = {'sAMAccountName': [sam], 'userPrincipalName': [sam + '@corpnet.loc'],
                           'displayName': [sam], 'objectClass': ['top', 'person', 'user'],
                           'memberOf': list(groups), '_password': 'a-good-long-password'}
    if primary:
        mockldap.PEOPLE[dn]['primaryGroupID'] = [primary]
    for g in groups:
        mockldap.GROUPS[g].setdefault('member', []).append(dn)
    return dn


def settings(admin='', ban='', ro='', nested=1, base=B):
    isemon.CONFIG.update({
        'directory': 1, 'directory_host': '127.0.0.1', 'directory_port': port,
        'directory_tls': 'none', 'directory_verify': 0, 'directory_base': base,
        'directory_bind': 'CN=isemon,OU=Service,DC=corpnet,DC=loc',
        'directory_password': 'the-service-password', 'directory_user_attr': 'sAMAccountName',
        'directory_admin_group': admin, 'directory_banadmin_group': ban,
        'directory_readonly_group': ro, 'directory_nested': nested})
    isemon.Daemon.DIR_WANTED_DNS.clear()


def both(sam):
    """(the old answer, the new one, searches the new one made)."""
    link = daemon.directory_reader()
    try:
        entry = daemon.directory_find(link, sam)
        old = daemon.directory_role(daemon.directory_groups(link, entry))
        calls = []
        real = link.search

        def counted(*a, **k):
            calls.append((a[0], k.get('scope', 2)))
            return real(*a, **k)
        link.search = counted
        new = daemon.directory_role_of(link, entry)
        return old, new, calls
    finally:
        link.close()


def same(what, sam, want):
    old, new, _ = both(sam)
    ok(what + ': as before (%s)' % want, (old, new), (want, want))


try:
    # The people and groups of the cases below.
    admins = group('NET Admins')
    bans = group('NET Bans')
    readers = group('NET Readers')
    # 2-5 levels, across OUs.
    l1 = group('Level1', ou='OU=Teams,' + B)
    l2 = group('Level2', [l1], ou='OU=Deep,OU=Teams,' + B)
    l3 = group('Level3', [l2])
    l4 = group('Level4', [l3], ou='OU=Other,' + B)
    mockldap.GROUPS[readers]['member'].append(l4)
    # A loop: A in B, B in A, and the loop inside the bans' group.
    ga = group('Loop A')
    gb = group('Loop B', [ga])
    mockldap.GROUPS[ga]['member'].append(gb)
    mockldap.GROUPS[bans]['member'].append(ga)
    # Special characters and diacritics in a group's name.
    odd = group('Správci (EU) *', ou='OU=Skupiny,' + B)
    # A group outside the base the directory is searched under.
    outside = group('Elsewhere Admins', ou='OU=Groups,DC=elsewhere,DC=loc')
    # Domain Users, a primary group: not in memberOf nor in member.
    domusers = group('Domain Users', ou='CN=Users,' + B)
    mockldap.GROUPS[readers]['member'].append(domusers)
    # The people.
    person('t388direct', [admins])
    person('t388deep', [l1])
    person('t388loop', [gb])
    person('t388both', [readers, admins])
    person('t388odd', [odd])
    person('t388none', [])
    person('t388primary', [], primary='513')
    person('t388out', [outside])
    mid = group('Mid Outside', ou='OU=Groups,DC=elsewhere,DC=loc')
    mockldap.GROUPS[admins]['member'].append(mid)
    person('t388via', [mid])

    print('The same answer as before')
    settings(admin=admins, ban=bans, ro=readers)
    same('1. directly in a group', 't388direct', 'fulladmin')
    same('2. four levels down, across OUs', 't388deep', 'readonly')
    same('3. a loop of groups, no endless walk', 't388loop', 'banadmin')
    same('8. in two: the first role wins', 't388both', 'fulladmin')
    same('7. in none', 't388none', None)
    same('4. a primary group, counted by neither', 't388primary', None)
    same('a chain through a group outside the base', 't388via', 'fulladmin')

    print('\nGroups written as names, and in another case')
    settings(admin='net admins', ban='NET BANS', ro='Net Readers')
    same('5. by name, lower case', 't388direct', 'fulladmin')
    same('...nested, by name', 't388deep', 'readonly')
    same('...the loop, by name in capitals', 't388loop', 'banadmin')
    settings(admin=admins.lower(), ban=bans.upper(), ro=readers)
    same('5. the distinguished name in another case', 't388direct', 'fulladmin')
    same('...and the bans\' in capitals', 't388loop', 'banadmin')
    settings(admin='%s; %s' % ('no such group', admins), ro=readers)
    same('a role given by two groups, one of them not there', 't388direct', 'fulladmin')

    print('\nSpecial characters, and diacritics')
    settings(admin=odd)
    same('6. ( ) * and diacritics, by distinguished name', 't388odd', 'fulladmin')
    settings(admin='Správci (EU) *')
    same('6. ...by name', 't388odd', 'fulladmin')

    print('\nOutside the base')
    settings(admin=outside)
    same('directly in a group outside the base: memberOf says so', 't388out', 'fulladmin')
    mockldap.GROUPS[outside]['member'].append(person('t388outdeep', [l1]))
    old, new, _ = both('t388deep')
    ok('nested into a group outside the base: neither counts it', (old, new), (None, None))

    print('\nNesting switched off')
    settings(admin=admins, ban=bans, ro=readers, nested=0)
    same('10. only memberOf: the direct one', 't388direct', 'fulladmin')
    same('10. ...the nested one is not counted', 't388deep', None)
    _, _, calls = both('t388deep')
    ok('10. ...and nothing more is asked of the directory', calls, [])

    print('\nWhat is asked')
    settings(admin=admins, ban=bans, ro=readers)
    _, _, calls = both('t388direct')
    ok('directly in the first role\'s group: nothing more asked', calls, [])
    _, _, calls = both('t388deep')
    ok('nested: only the person\'s own entry is asked about membership',
       [c for c in calls if c[1] != 0], [])
    ok('...one question per group, in the roles\' order',
       [c[0] for c in calls if c[0].startswith('CN=t388')],
       ['CN=t388deep,' + P] * 3)
    _, _, again = both('t388deep')
    ok('...which group is which: kept a few minutes',
       [c for c in again if not c[0].startswith('CN=t388')], [])

    print('\nThe directory not answering')
    settings(admin=admins, ban=bans, ro=readers)
    link = daemon.directory_reader()
    entry = daemon.directory_find(link, 't388deep')

    def broken(*a, **k):
        raise isemon.LdapError('the domain controller went away')
    link.search = broken
    isemon.Daemon.DIR_WANTED_DNS.clear()
    ok('9. nested unknown: refused, never let in', daemon.directory_role_of(link, entry), None)
    entry = daemon.directory_find(daemon.directory_reader(), 't388direct')
    ok('9. ...the direct answer still stands, as before',
       daemon.directory_role_of(link, entry), 'fulladmin')
    link.close()

    print('\nA thousand groups: the time')
    mockldap.make_groups(3000, first=5000)
    settings(admin=admins, ban=bans, ro=readers)
    link = daemon.directory_reader()
    entry = daemon.directory_find(link, 't388deep')
    t0 = time.time()
    old = daemon.directory_role(daemon.directory_groups(link, entry))
    t_old = time.time() - t0
    daemon.directory_role_of(link, entry)            # which group is which, kept
    t0 = time.time()
    new = daemon.directory_role_of(link, entry)
    t_new = time.time() - t0
    link.close()
    print('        old %.0f ms, new %.0f ms' % (t_old * 1000, t_new * 1000))
    ok('the same answer', (old, new), ('readonly', 'readonly'))
    ok('...and quicker', t_new < t_old)

    print('\nSigning in: the role at once, every group afterwards')
    settings(admin=admins, ban=bans, ro=readers)
    got = daemon.login('t388deep', 'a-good-long-password', ip='10.0.0.9')
    ok('signed in with the role the nesting gives', (got['name'], got['role']),
       ('t388deep', 'readonly'))
    want = sorted(daemon.directory_groups(daemon.directory_reader(),
                                          daemon.directory_find(daemon.directory_reader(),
                                                                't388deep')))[:40]
    for _ in range(50):
        if (store.user('t388deep') or {}).get('groups') == ', '.join(want):
            break
        time.sleep(0.1)
    ok('every group, nested ones too, kept for the accounts page after',
       (store.user('t388deep') or {}).get('groups'), ', '.join(want))
    ok('...the nested ones among them', readers.lower() in (store.user('t388deep') or {})
       .get('groups', ''))
    store.remember_directory_user({'name': 't388deep', 'role': 'readonly', 'groups': ['x'],
                                   'groups_later': True})
    ok('a sign-in after keeps the list known while it is asked again',
       (store.user('t388deep') or {}).get('groups'), ', '.join(want))
    store.remember_directory_user({'name': 't388deep', 'role': 'readonly', 'groups': ['x']})
    ok('...and nesting off writes the direct list, as before',
       (store.user('t388deep') or {}).get('groups'), 'x')

    print('\nThe recheck of who is signed in')
    settings(admin=admins, ban=bans, ro=readers, nested=1)
    isemon.CONFIG['directory_recheck_min'] = 1
    got = daemon.login('t388loop', 'a-good-long-password', ip='10.0.0.9')
    ok('signed in as bans', got['role'], 'banadmin')
    mockldap.GROUPS[bans]['member'].remove(ga)
    daemon._directory_looked = 0
    daemon.directory_recheck()
    ok('out of the nested group: signed out and no rights', (store.user('t388loop') or {})
       .get('role') != 'banadmin', True)
finally:
    stop.set()

print('\n%d ok, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
