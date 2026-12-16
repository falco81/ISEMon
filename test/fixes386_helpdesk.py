#!/usr/bin/env python3
"""1.10.386: the helpdesk - what isemon sees wrong raised as tickets in Jira
Service Management (Settings -> Helpdesk (Jira), docs/helpdesk-jira.md), after
acme's 1.0.152.

Against a Jira of its own on 127.0.0.1, in both its shapes - Cloud (a service
desk request, basic sign-in with an e-mail and an API token, the new search)
and Data Center (a project's issue, a personal access token, the old search):

  * off by default, and nothing at all asked of anybody while it is off; the
    first time it is on it is the trial, which sends nothing;
  * only the three worst categories on by default;
  * a request (and an issue) raised once, commented while it lasts, closed
    with a transition when it has been over long enough, the same ticket
    again when it comes back soon;
  * found by its label after the state was lost, never raised twice;
  * the limits, the storm, the quiet hours, maintenance;
  * a ticket a person closed left closed;
  * 401, 403, 404 and a Jira that is down: said, and not asked again at once;
  * the token sealed, never in the API, the log, the events or a ticket;
  * what is wrong, from isemon's own state, under keys that stay;
  * the routes a full administrator's, the command line.

    ./test/fixes386_helpdesk.py
"""
import base64
import io
import json
import os
import random
import re
import sys
import tempfile
import threading
import time
import types
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
# The fake Jira is on 127.0.0.1: asked straight, whatever proxy the machine
# running the test has in its environment.
for _k in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy'):
    os.environ.pop(_k, None)
import isemon                                        # noqa: E402

PASS = FAIL = 0
PORT = 19400 + random.randint(0, 90)


def ok(what, got, want=True):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print('  ok    %s' % what)
    else:
        FAIL += 1
        print('  FAIL  %s\n          got  %r\n          want %r' % (what, got, want))


def refused(what, fn, *args):
    try:
        fn(*args)
        ok(what, 'taken', 'refused')
    except ValueError as e:
        ok(what, bool(str(e)), True)


work = Path(tempfile.mkdtemp(prefix='isemon-386hd-'))
state = work / 'state'
state.mkdir()
isemon.STATE_DIR = state
isemon.DB_FILE = state / 'isemon.db'
isemon.BACKUP_DIR = state / 'backups'
isemon.DUMP_DIR = state / 'dumps'
isemon.RUN_DIR = state
isemon.LOG_DIR = state
isemon.CONFIG_FILE = state / 'config.json'
isemon._LOG_PATH = state / 'd.log'
isemon.TOKEN_FILE = state / 'api-token'
isemon.CONFIG.clear()
isemon.CONFIG.update(isemon.DEFAULTS)
isemon.CONFIG.update({'api_port': PORT, 'geo': 0, 'site_name': 'Test site',
                      'acme_name': 'isemon.example.test'})
store = isemon.Storage(isemon.DB_FILE)
daemon = isemon.Daemon(store)
H = isemon
TOKEN = 'Jira-Token-Secret-42'


# ---- a Jira of its own ------------------------------------------------------------
class Jira(object):
    """Cloud or Data Center: the calls isemon makes, and nothing else."""

    def __init__(self):
        self.reset()

    def reset(self, variant='cloud'):
        self.variant = variant
        self.calls = []
        self.issues = {}
        self.n = 100
        self.fail = None               # (status, body) for every call
        self.no_priority = False       # a request type without the priority on its form
        self.done = set()              # issues closed
        self.labels_open = {}          # label -> key (the JQL search)
        self.temp = None

    def handle(self, h, method):
        u = urllib.parse.urlsplit(h.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        n = int(h.headers.get('Content-Length') or 0)
        raw = h.rfile.read(n) if n else b''
        if 'multipart/form-data' in (h.headers.get('Content-Type') or ''):
            body = {'multipart': raw, 'xsrf': h.headers.get('X-Atlassian-Token')}
        else:
            body = json.loads(raw.decode('utf-8')) if raw else None
        auth = h.headers.get('Authorization') or ''
        self.calls.append({'method': method, 'path': u.path, 'query': q, 'body': body,
                           'auth': auth})
        if self.fail:
            return self.fail
        want = ('Basic ' + base64.b64encode(('jan@firm.test:' + TOKEN).encode()).decode()
                if self.variant == 'cloud' else 'Bearer ' + TOKEN)
        if auth != want:
            return 401, {'errorMessages': ['You are not authenticated']}
        p = u.path
        parts = p.split('/')
        if p == '/rest/api/2/serverInfo':
            return 200, {'deploymentType': 'Cloud' if self.variant == 'cloud' else 'DataCenter',
                         'version': '1001.0.0' if self.variant == 'cloud' else '10.3.4',
                         'serverTitle': 'Firm Jira'}
        if p == '/rest/api/2/myself':
            return 200, {'displayName': 'isemon robot', 'accountId': '5b10ac', 'name': 'isemon',
                         'emailAddress': 'jan@firm.test'}
        if p == '/rest/servicedeskapi/servicedesk':
            return 200, {'isLastPage': True,
                         'values': [{'id': '10', 'projectKey': 'HD', 'projectName': 'Helpdesk'},
                                    {'id': '11', 'projectKey': 'NET', 'projectName': 'Network'}]}
        if p.startswith('/rest/servicedeskapi/servicedesk/') and p.endswith('/requesttype'):
            return 200, {'isLastPage': True, 'values': [
                {'id': '25', 'name': 'Incident', 'description': 'Something broke'},
                {'id': '26', 'name': 'Security incident', 'description': ''}]}
        if p == '/rest/servicedeskapi/request' and method == 'POST':
            fv = body['requestFieldValues']
            if self.no_priority and ('priority' in fv or 'labels' in fv):
                return 400, {'errorMessage': 'The field priority is not on the form'}
            self.n += 1
            key = 'HD-%d' % self.n
            self.issues[key] = {'via': 'request', 'body': body, 'comments': [],
                                'labels': list(fv.get('labels') or [])}
            for lb in fv.get('labels') or []:
                self.labels_open[lb] = key
            return 201, {'issueId': str(self.n), 'issueKey': key,
                         '_links': {'web': 'http://portal/%s' % key}}
        if p == '/rest/api/2/issue' and method == 'POST':
            self.n += 1
            key = '%s-%d' % (body['fields']['project']['key'], self.n)
            self.issues[key] = {'via': 'issue', 'body': body, 'comments': [],
                                'labels': list(body['fields'].get('labels') or [])}
            for lb in body['fields'].get('labels') or []:
                self.labels_open[lb] = key
            return 201, {'id': str(self.n), 'key': key}
        if p.endswith('/attachTemporaryFile'):
            self.temp = body
            return 201, {'temporaryAttachments': [{'temporaryAttachmentId': 'tmp-1'}]}
        if p.startswith('/rest/servicedeskapi/request/') and p.endswith('/attachment'):
            self.issues[parts[4]].setdefault('files', []).append(self.temp['multipart'])
            return 201, {}
        if p.startswith('/rest/api/2/issue/') and p.endswith('/attachments'):
            self.issues[parts[5]].setdefault('files', []).append(body['multipart'])
            return 200, [{'id': '1'}]
        if p.startswith('/rest/servicedeskapi/request/') and p.endswith('/comment'):
            if parts[4] not in self.issues:
                return 404, {'errorMessage': 'no such request'}
            self.issues[parts[4]]['comments'].append(('sd', body))
            return 201, {'id': '1'}
        if p.startswith('/rest/api/2/issue/') and p.endswith('/comment'):
            if parts[5] not in self.issues:
                return 404, {'errorMessages': ['Issue does not exist']}
            self.issues[parts[5]]['comments'].append(('api', body))
            return 201, {'id': '1'}
        if p.startswith('/rest/api/2/issue/') and p.endswith('/transitions'):
            key = parts[5]
            if method == 'GET':
                return 200, {'transitions': [{'id': '5', 'name': 'Resolve',
                                              'to': {'name': 'Resolved'}},
                                             {'id': '901', 'name': 'Reopen',
                                              'to': {'name': 'Open'}}]}
            t = body['transition']['id']
            if t == '5':
                self.done.add(key)
                for lb in self.issues[key]['labels']:
                    if self.labels_open.get(lb) == key:
                        self.labels_open.pop(lb)
            else:
                self.done.discard(key)
            self.issues[key].setdefault('moves', []).append(t)
            return 204, None
        if p.startswith('/rest/api/2/issue/') and len(parts) == 6 and method == 'GET':
            if parts[5] not in self.issues:
                return 404, {'errorMessages': ['Issue does not exist']}
            done = parts[5] in self.done
            return 200, {'key': parts[5], 'fields': {'status': {
                'name': 'Done' if done else 'Open',
                'statusCategory': {'key': 'done' if done else 'new'}}}}
        if p.startswith('/rest/api/2/issue/') and len(parts) == 6 and method == 'PUT':
            return 204, None
        if p in ('/rest/api/3/search/jql', '/rest/api/2/search'):
            if p != ('/rest/api/3/search/jql' if self.variant == 'cloud' else '/rest/api/2/search'):
                return 410, {'errorMessages': ['gone']}
            m = re.search(r'labels = "([^"]+)"', q.get('jql', ''))
            key = self.labels_open.get(m.group(1)) if m else None
            return 200, {'issues': [{'key': key}] if key and key not in self.done else []}
        if p == '/rest/api/2/project':
            return 200, [{'key': 'OPS', 'name': 'Operations', 'id': '3'}]
        if p.startswith('/rest/api/2/project/'):
            return 200, {'issueTypes': [{'id': '1', 'name': 'Incident'},
                                        {'id': '2', 'name': 'Sub', 'subtask': True}]}
        if p == '/rest/api/2/priority':
            return 200, [{'id': '1', 'name': 'Highest'}, {'id': '2', 'name': 'High'}]
        return 404, {'errorMessages': ['no %s %s here' % (method, p)]}


JIRA = Jira()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _go(self, method):
        st, d = JIRA.handle(self, method)
        raw = b'' if d is None else json.dumps(d).encode()
        self.send_response(st)
        self.send_header('Content-Type', 'application/json')
        if st == 429:
            self.send_header('Retry-After', '120')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self._go('GET')

    def do_POST(self):
        self._go('POST')

    def do_PUT(self):
        self._go('PUT')


SRV = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
threading.Thread(target=SRV.serve_forever, daemon=True).start()
URL = 'http://127.0.0.1:%d' % SRV.server_address[1]


def P(level='bad', title='A Security log of dc1 was cleared', node='', pane='winsec'):
    return {'level': level, 'node': node, 'title': title, 'said': '', 'pane': pane}


def cloud(**more):
    b = {'on': True, 'trial': False, 'variant': 'cloud', 'url': URL, 'auth': 'basic',
         'user': 'jan@firm.test', 'token': TOKEN, 'how': 'request', 'servicedesk_id': '10',
         'request_type_id': '25', 'resolve_after_min': 30, 'reopen_h': 24, 'repeat_h': 24,
         'per_hour': 6, 'per_day': 30, 'storm': 5, 'quiet': {'on': False}, 'routes': [],
         'exclude': [], 'muted': {}, 'lang': 'en'}
    b['categories'] = {c: {'on': True, 'level': 'warn', 'delay_min': 0, 'repeat_h': 0}
                       for c in H.HD_CAT_IDS}
    b.update(more)
    return b


def fresh(**more):
    """A clean start: Jira empty, the helpdesk's meta gone, set as asked."""
    JIRA.reset(more.pop('jira', 'cloud'))
    for k in (H.HD_CONFIG_KEY, H.HD_STATE_KEY, H.HD_LOG_KEY):
        store.set_meta(k, '')
    if more.pop('setup', True):
        H.helpdesk_save(store, cloud(**more), 'test')


def run(problems, now=None):
    return H.helpdesk_run(store, problems=problems, now=now)


def requests_made():
    return [c for c in JIRA.calls if c['path'] in ('/rest/servicedeskapi/request',
                                                   '/rest/api/2/issue') and c['method'] == 'POST']


try:
    # ------------------------------------------------------------------------
    print('Off by default, and the three worst kinds only')
    d = H.helpdesk_defaults()
    ok('off, and the trial the first time it is on', (d['on'], d['trial']), (False, True))
    ok('the categories on as it comes', sorted(c for c, v in d['categories'].items() if v['on']),
       ['disks', 'domain_attack', 'protection'])
    ok('...isemon stopped protecting: faults, 15 min, Highest',
       {k: d['categories']['protection'][k] for k in ('level', 'delay_min', 'priority')},
       {'level': 'bad', 'delay_min': 15, 'priority': 'Highest'})
    ok('...an attack on the domain: faults, at once, Highest',
       {k: d['categories']['domain_attack'][k] for k in ('level', 'delay_min', 'priority')},
       {'level': 'bad', 'delay_min': 0, 'priority': 'Highest'})
    ok('...the disks: faults, 30 min, High',
       {k: d['categories']['disks'][k] for k in ('level', 'delay_min', 'priority')},
       {'level': 'bad', 'delay_min': 30, 'priority': 'High'})
    ok('...the database sooner: 10 min', H.helpdesk_delay_of(d, 'db:open', 'protection'), 10)
    ok('...the ISE log as the category', H.helpdesk_delay_of(d, 'log:ise', 'protection'), 15)
    ok('the floods: 3 an hour, 10 a day, a storm above 4 in 10 min',
       (d['per_hour'], d['per_day'], d['storm'], d['storm_window_min']), (3, 10, 4, 10))
    ok('...closed after 30 min gone, a comment a day, back within a day, the label looked for',
       (d['resolve_after_min'], d['repeat_h'], d['reopen_h'], d['dedupe'], d['key_label']),
       (30, 24, 24, True, True))
    ok('...the labels isemon-', (d['labels'], H.helpdesk_key_label('db:open').startswith(
        'isemon-')), (['isemon'], True))
    for k, c in (('db:open', 'protection'), ('db:writes', 'protection'), ('log:ise', 'protection'),
                 ('router:sync', 'protection'), ('win:cleared:dc1', 'domain_attack'),
                 ('win:replication:EVIL$', 'domain_attack'), ('win:spray:10.0.0.9', 'domain_watch'),
                 ('win:brute:jan', 'domain_watch'), ('disk:/var', 'disks'),
                 ('storage:unrotated', 'disks'), ('tls:expired', 'certificate'),
                 ('backup:remote', 'backups'), ('selinux:fixable', 'security'),
                 ('root-parts', 'updates'), ('todo:x', 'updates'), ('weird', 'other')):
        ok('%s is %s' % (k, c), H.helpdesk_category_of(k), c)
    ok('the proxy has a switch for it, off', (isemon.DEFAULTS['proxy_helpdesk'],
                                              'helpdesk' in isemon.PROXY_USES), (0, True))

    # Nothing is asked of anybody while it is off - not even what is wrong.
    asked = []
    real_run = H.helpdesk_run
    H.helpdesk_run = lambda *a, **k: asked.append(1)
    H.HD_TICK['at'] = 0.0
    H.helpdesk_tick(daemon)
    ok('off: the tick does nothing', asked, [])
    store.set_meta(H.HD_CONFIG_KEY, json.dumps({'on': True}))
    H.HD_TICK['at'] = 0.0
    H.helpdesk_tick(daemon)
    H.helpdesk_tick(daemon)
    ok('on: a turn, at most once a minute', asked, [1])
    H.helpdesk_run = real_run
    store.set_meta(H.HD_CONFIG_KEY, '')
    ok('...and the daemon\'s loop has it behind', "self.behind('helpdesk', lambda: "
       "helpdesk_tick(self)" in (ROOT / 'isemon.py').read_text())
    fresh(setup=False)
    ok('off: a run sends nothing', (run({'win:cleared:dc1': P()})['made'], JIRA.calls), (0, []))

    # ------------------------------------------------------------------------
    print('\nThe settings checked, the token sealed')
    refused('on with no address, no token', H.helpdesk_clean, store, {'on': True})
    refused('an address that is no web address', H.helpdesk_clean, store, {'url': 'ftp://x'})
    refused('a project key that is none', H.helpdesk_clean, store, {'project_key': 'not a key'})
    refused('a label with a space', H.helpdesk_clean, store, {'labels': ['two words']})
    refused('other fields that are no JSON', H.helpdesk_clean, store, {'extra_fields': '{x'})
    refused('a request with no service desk', H.helpdesk_clean, store, cloud(servicedesk_id=''))
    refused('a category there is not', H.helpdesk_clean, store, {'categories': {'nope': {}}})
    fresh()
    raw = store.get_meta(H.HD_CONFIG_KEY)
    ok('the token sealed in the database', (TOKEN in raw, 'sealed:' in raw), (False, True))
    pub = H.helpdesk_public(store)
    ok('...said to be set, the mask in its place', (pub['token_set'], pub['token'],
                                                   TOKEN in json.dumps(pub)),
       (True, H.HD_MASK, False))
    ok('...opened for the work', H.helpdesk_config(store)['token'], TOKEN)
    H.helpdesk_save(store, {'token': H.HD_MASK, 'per_hour': 3}, 'test')
    H.helpdesk_save(store, {'extra_fields': [], 'muted': []}, 'test')
    ok('an empty object the page\'s relay made a list: nothing, not an error',
       (H.helpdesk_config(store)['extra_fields'], H.helpdesk_config(store)['muted']), ({}, {}))
    ok('the mask sent back keeps the token', (H.helpdesk_config(store)['token'],
                                              H.helpdesk_config(store)['per_hour']), (TOKEN, 3))

    # ------------------------------------------------------------------------
    print('\nThe trial sends nothing')
    fresh(trial=True)
    got = run({'win:cleared:dc1': P()})
    ok('nothing made, Jira not asked', (got['made'], JIRA.calls), (0, []))
    ok('...what it would raise said', (len(got['said']), H.helpdesk_log_rows(store)[0]['action']),
       (1, 'trial'))
    run({'win:cleared:dc1': P()})
    ok('...said once, not every minute',
       len([r for r in H.helpdesk_log_rows(store) if r['action'] == 'trial']), 1)
    H.helpdesk_save(store, {'trial': False}, 'test')
    ok('out of the trial: raised for real', run({'win:cleared:dc1': P()})['made'], 1)

    # ------------------------------------------------------------------------
    print('\nCloud: a request raised once, commented, closed, the same again when back')
    fresh()
    t0 = time.time()
    pr = {'win:cleared:dc1': P()}
    got = run(pr, t0)
    made = requests_made()
    fv = made[0]['body']['requestFieldValues'] if made else {}
    ok('one request', (got['made'], len(made)), (1, 1))
    ok('...in the service desk and its request type',
       (made[0]['body']['serviceDeskId'], made[0]['body']['requestTypeId']), ('10', '25'))
    ok('...its summary', fv.get('summary'), '[isemon] A Security log of dc1 was cleared')
    ok('...the link to the pane', 'https://isemon.example.test/#settings/winsec'
       in fv.get('description', ''))
    ok('...what to do for its kind', 'the Domain page' in fv.get('description', ''))
    ok('...the label of the problem, isemon\'s too', (
        H.helpdesk_key_label('win:cleared:dc1', H.helpdesk_config(store)) in fv.get('labels'),
        'isemon' in fv.get('labels')), (True, True))
    ok('...an attack on the domain at Highest', fv.get('priority'), {'name': 'Highest'})
    ok('...the token nowhere in it', TOKEN in json.dumps(made), False)
    ok('...the log attached', len(list(JIRA.issues.values())[0].get('files') or []), 1)
    ok('...an event said so', bool(store.db.execute(
        "SELECT 1 FROM events WHERE kind = 'helpdesk' AND detail LIKE '%HD-101%'").fetchone()))
    run(pr, t0 + 60)
    ok('not twice', len(requests_made()), 1)
    key = list(JIRA.issues)[0]
    run(pr, t0 + 25 * 3600)
    ok('still there after 24 h: a comment, internal', (
        len(JIRA.issues[key]['comments']), JIRA.issues[key]['comments'][0][1].get('public')),
       (1, False))
    run({}, t0 + 26 * 3600)
    run(pr, t0 + 26 * 3600 + 600)
    ok('gone for a moment: not closed', key in JIRA.done, False)
    run({}, t0 + 27 * 3600)
    run({}, t0 + 27 * 3600 + 31 * 60)
    ok('gone for long enough: commented and resolved', (key in JIRA.done,
                                                        JIRA.issues[key].get('moves')), (True, ['5']))
    ok('...the log says closed', H.helpdesk_log_rows(store)[0]['action'], 'close')
    H.helpdesk_save(store, {'reopen_transition': 'Reopen'}, 'test')
    run(pr, t0 + 30 * 3600)
    ok('back within the day: the same ticket, moved back', (
        len(JIRA.issues), JIRA.issues[key]['moves']), (1, ['5', '901']))
    ok('...and commented that it is back', 'It is back.' in str(JIRA.issues[key]['comments'][-1]))
    ok('...its ticket again', H.helpdesk_state(store)['tickets']['win:cleared:dc1']['ticket'],
       key)

    # ------------------------------------------------------------------------
    print('\nData Center: an issue of a project, a personal access token')
    fresh(jira='dc', variant='dc', auth='bearer', user='', how='issue', project_key='OPS',
          issue_type='Incident', servicedesk_id='', request_type_id='', assignee='jsmith',
          components=['Network'])
    run({'db:open': P('bad', 'the database is not open', pane='db')})
    ok('the issue raised', list(JIRA.issues), ['OPS-101'])
    f = JIRA.issues['OPS-101']['body']['fields'] if JIRA.issues else {}
    ok('...its type, assignee, components, priority',
       (f.get('issuetype'), f.get('assignee'), f.get('components'), f.get('priority')),
       ({'name': 'Incident'}, {'name': 'jsmith'}, [{'name': 'Network'}], {'name': 'Highest'}))
    ok('...the old search asked first', any(c['path'] == '/rest/api/2/search' for c in JIRA.calls))
    ok('...every call with the token as a bearer', all(c['auth'] == 'Bearer ' + TOKEN
                                                      for c in JIRA.calls))
    t0 = time.time()
    run({}, t0 + 3600)
    run({}, t0 + 2 * 3600)
    ok('...closed when over', 'OPS-101' in JIRA.done)

    # ------------------------------------------------------------------------
    print('\nWhat waits, what is off, muted, left out')
    cats = cloud()['categories']
    cats['protection'].update(delay_min=120)
    cats['certificate'].update(on=False)
    cats['disks'].update(level='bad')
    fresh(categories=cats, exclude=['/mnt/lab'])
    t0 = time.time()
    pr = {'router:sync': P('bad', 'the firewall is out of sync'),
          'tls:expiring': P('warn', 'runs out'), 'disk:/var': P('warn', 'nearly full'),
          'disk:/mnt/lab': P('bad', 'The disk /mnt/lab is 99% full'),
          'backup:remote': P('bad', 'the last backup failed')}
    H.helpdesk_mute(store, 'backup:remote', 0, 'test')
    rows = {r['key']: r for r in H.helpdesk_plan(H.helpdesk_config(store), pr,
                                                 H.helpdesk_state(store), t0)}
    ok('the verdicts', {k: rows[k]['verdict'] for k in rows},
       {'router:sync': 'wait', 'tls:expiring': 'off', 'disk:/var': 'off',
        'disk:/mnt/lab': 'skip', 'backup:remote': 'muted'})
    run(pr, t0)
    ok('nothing raised yet', JIRA.issues, {})
    run(pr, t0 + 121 * 60)
    ok('what waited, raised after its delay', len(JIRA.issues), 1)
    H.helpdesk_mute(store, 'backup:remote', t0 + 3 * 3600, 'test')
    run(pr, t0 + 4 * 3600)
    ok('muted until a time: raised after it', len(JIRA.issues), 2)

    # ------------------------------------------------------------------------
    print('\nThe floods')
    fresh(per_hour=2, storm=0)
    t0 = time.time()
    pr = {'win:cleared:dc%d' % i: P('bad', 'dc%d cleared' % i) for i in range(5)}
    got = run(pr, t0)
    ok('two an hour: two raised, three held', (got['made'], got['held']), (2, 3))
    ok('...nothing more within the hour', run(pr, t0 + 600)['made'], 0)
    ok('...two more the next hour', run(pr, t0 + 3700)['made'], 2)
    fresh(storm=3)
    t0 = time.time()
    pr = {'win:cleared:dc%d' % i: P('bad', 'dc%d cleared' % i) for i in range(7)}
    got = run(pr, t0)
    key, iss = (list(JIRA.issues.items()) or [(None, {})])[0]
    ok('a storm: one ticket', (got['made'], len(JIRA.issues)), (1, 1))
    ok('...that lists them all', ('7' in iss['body']['requestFieldValues']['summary'],
                                  'dc6 cleared' in iss['body']['requestFieldValues'][
                                      'description']), (True, True))
    run({k: v for k, v in list(pr.items())[:2]}, t0 + 3600)
    ok('...some over: still open', key in JIRA.done, False)
    run({}, t0 + 2 * 3600)
    run({}, t0 + 3 * 3600)
    ok('...all over: closed, once', (key in JIRA.done, len(JIRA.issues)), (True, 1))
    h = time.localtime().tm_hour
    fresh(quiet={'on': True, 'from': h, 'to': (h + 2) % 24, 'bad_through': True})
    run({'tls:expiring': P('warn', 'runs out in 9 days'),
         'win:cleared:dc1': P('bad', 'dc1 cleared')})
    ok('the quiet hours: the fault goes, the warning waits', [
        v['body']['requestFieldValues']['summary'] for v in JIRA.issues.values()],
        ['[isemon] dc1 cleared'])
    fresh()
    real_maint = H.maintenance_now
    H.maintenance_now = lambda: {'on': True}
    got = run({'win:cleared:dc1': P()})
    ok('maintenance: held', (got['made'], JIRA.issues), (0, {}))
    H.maintenance_now = real_maint
    ok('...and raised once it is over', run({'win:cleared:dc1': P()})['made'], 1)

    # ------------------------------------------------------------------------
    print('\nA person, a lost state, a form without the priority')
    fresh()
    t0 = time.time()
    pr = {'router:sync': P('bad', 'the firewall is out of sync')}
    run(pr, t0)
    key = list(JIRA.issues)[0]
    JIRA.done.add(key)
    run(pr, t0 + 25 * 3600)
    ok('closed by a person while it lasts: no comment', (JIRA.issues[key]['comments'],
                                                        H.helpdesk_log_rows(store)[0]['action']),
       ([], 'left'))
    run({}, t0 + 26 * 3600)
    run({}, t0 + 27 * 3600)
    ok('...and not touched when it is over', (JIRA.issues[key]['comments'],
                                              'moves' in JIRA.issues[key]), ([], False))
    fresh()
    JIRA.issues['HD-7'] = {'via': 'request', 'comments': [], 'labels': []}
    JIRA.labels_open[H.helpdesk_key_label('router:sync', H.helpdesk_config(store))] = 'HD-7'
    run({'router:sync': P('bad', 'out of sync')})
    ok('the state lost: the open issue with its label taken, not a new one',
       (list(JIRA.issues), H.helpdesk_state(store)['tickets']['router:sync']['ticket'],
        H.helpdesk_log_rows(store)[0]['action']), (['HD-7'], 'HD-7', 'found'))
    fresh()
    JIRA.no_priority = True
    run({'router:sync': P('bad', 'out of sync')})
    fv = list(JIRA.issues.values())[0]['body']['requestFieldValues'] if JIRA.issues else {}
    ok('a form without the priority: raised without it', (len(JIRA.issues), 'priority' in fv),
       (1, False))
    ok('...the priority and the label put on the issue after',
       any(c['method'] == 'PUT' for c in JIRA.calls))
    fresh()
    run({'router:sync': P()})
    ok('forgotten here, Jira untouched', (H.helpdesk_forget(store, 'router:sync', 'test'),
                                          'router:sync' in H.helpdesk_state(store)['tickets']),
       (True, False))

    # ------------------------------------------------------------------------
    print('\nJira refusing: said, and not asked again at once')
    fresh()
    JIRA.fail = (500, {'errorMessages': ['database down']})
    t0 = time.time()
    got = run({'router:sync': P()}, t0)
    ok('the error said', 'database down' in got['error'])
    ok('...a while before it is asked again', H.helpdesk_state(store)['back_until'] > t0 + 200)
    n = len(JIRA.calls)
    run({'router:sync': P()}, t0 + 60)
    ok('...not asked a minute later', len(JIRA.calls), n)
    ev = store.db.execute("SELECT detail FROM events WHERE kind = 'helpdesk' ORDER BY id DESC "
                          "LIMIT 1").fetchone()
    ok('...an event says so', bool(ev) and 'database down' in ev['detail'])
    JIRA.fail = None
    ok('...raised once it answers again', run({'router:sync': P()}, t0 + 400)['made'], 1)
    for st, words in ((403, '403'), (404, '404')):
        fresh()
        JIRA.fail = (st, {'errorMessages': ['nope']})
        got = run({'router:sync': P()})
        ok('%d: said, and the turn waits' % st, (words in got['error'],
                                                 H.helpdesk_state(store)['back_until'] > 0),
           (True, True))
    fresh()
    JIRA.fail = (429, {'errorMessages': ['slow down']})
    t0 = time.time()
    run({'router:sync': P()}, t0)
    ok('429: its Retry-After kept', int(H.helpdesk_state(store)['back_until'] - t0), 120)
    JIRA.fail = None
    H.helpdesk_save(store, {'token': 'wrong-token'}, 'test')
    got = H.helpdesk_try(store)
    ok('a wrong token: 401 said at the first step', (got['ok'], '401' in got['steps'][0]['words']),
       (False, True))
    # Asked at once (Run a turn now), not after the wait the 429 left.
    got = H.helpdesk_run(store, problems={'router:sync': P()}, force=True)
    ok('...and by the turn', '401' in got['error'])

    # ------------------------------------------------------------------------
    print('\nTry it, the pickers, the preview, a test ticket')
    fresh()
    got = H.helpdesk_try(store)
    ok('every step good', (got['ok'], [s['step'] for s in got['steps']]),
       (True, ['what Jira it is', 'who isemon signs in as', 'the service desks',
               'its request types']))
    ok('...who it signs in as', got['info'].get('me'), 'isemon robot')
    ok('the service desks', [x['id'] for x in H.helpdesk_lookup(store, 'servicedesks', {})[
        'items']], ['10', '11'])
    ok('the request types', H.helpdesk_lookup(store, 'request_types', {'servicedesk_id': '10'})[
        'items'][1]['name'], 'Security incident')
    ok('the issue types, no subtasks', H.helpdesk_lookup(store, 'issue_types', {
        'project_key': 'OPS'})['items'], [{'id': '1', 'name': 'Incident'}])
    ok('the settings typed tried before Save', H.helpdesk_try(store, dict(
        cloud(), token='wrong-again'))['ok'], False)
    H.helpdesk_save(store, {'summary': 'ISEMON: {title} ({category})', 'lang': 'both',
                            'format': 'wiki', 'summary_cs': '[isemon] {title} (cz)'}, 'test')
    smp = H.helpdesk_sample(store, daemon, None, 'win:cleared:dc1', problems={})
    ok('the preview of an example', (smp['key'], smp['ticket']['summary'].endswith('(cz)')),
       ('win:cleared:dc1', True))
    d = smp['ticket']['description']
    ok('...in both languages, in wiki markup', all(w in d for w in (
        'Co dělat', 'What to do', '||', '----', 'Kdo')), True)
    ok('...its log', 'Warnings and faults' in smp['attachment']['text'] or
       smp['attachment']['size'] > 0)
    got = H.helpdesk_test_ticket(store, 'jan')
    fv = JIRA.issues[got['key']]['body']['requestFieldValues']
    ok('a test ticket, labelled so', (got['key'].startswith('HD-'), 'isemon-test' in fv['labels']),
       (True, True))
    ok('...no priority on it', 'priority' in fv, False)

    # ------------------------------------------------------------------------
    print('\nWhat is wrong, from isemon itself')
    real = {'health': daemon.health, 'winsec_on': daemon.winsec_on,
            'win_incidents': daemon.win_incidents, 'cert_days': daemon.webroot.cert_days,
            'rb_history': H.rb_history, 'rb_targets': H.rb_targets, 'alerts_now': H.alerts_now}
    H.alerts_now = lambda d: []
    for says, key in (('the database is not open', 'db:open'),
                      ('the database is refusing writes', 'db:writes'),
                      ('no ISE log is set up', 'log:ise'), ('no ISE log is there', 'log:ise'),
                      ('the ISE log cannot be read', 'log:ise'),
                      ('the firewall is out of sync', 'router:sync')):
        daemon.health = (lambda s: lambda tails, blocked='': {'level': 'crit', 'says': s})(says)
        got = H.helpdesk_problems(daemon)
        ok('"%s" is %s, a fault' % (says, key), (key in got, (got.get(key) or {}).get('level'),
                                                 H.helpdesk_category_of(key)),
           (True, 'bad', 'protection'))
    daemon.health = lambda tails, blocked='': {'level': 'warn', 'says': 'banning is OFF'}
    got = H.helpdesk_problems(daemon)
    ok('a warning of the header is none of them', [k for k in got if k.split(':')[0] in (
        'db', 'log', 'router')], [])
    daemon.health = lambda tails, blocked='': {'level': 'ok', 'says': 'watching'}
    H.STORE_ALERT.update(at=time.time(), busy=False, all=[
        {'key': 'disk:/var', 'level': 'crit', 'title': 'The disk /var is 96% full', 'says': 'x'},
        {'key': 'disk:/home', 'level': 'warn', 'title': 'The disk /home will be full', 'says': ''},
        {'key': 'unrotated', 'level': 'crit', 'title': 'Logs nothing rotates', 'says': ''},
        {'key': 'stuck:/var/log/x', 'level': 'info', 'title': 'no', 'says': ''}])
    got = H.helpdesk_problems(daemon)
    ok('the disks: crit a fault, warn a warning, info nothing',
       {k: v['level'] for k, v in got.items() if H.helpdesk_category_of(k) == 'disks'},
       {'disk:/var': 'bad', 'disk:/home': 'warn', 'storage:unrotated': 'bad'})
    ok('...the mount among the facts', got['disk:/var']['facts'], [('Mount', '/var')])
    H.STORE_ALERT.update(all=[])
    daemon.winsec_on = lambda: True
    daemon.win_incidents = lambda since, *a, **k: [
        {'kind': 'cleared', 'level': 'crit', 'words': 'A Security log was cleared',
         'who': 'dc1', 'domain': 'FIRM', 'n': 1, 'last': time.time()},
        {'kind': 'replication', 'level': 'crit', 'words': 'An account replicated the directory',
         'who': 'EVIL$', 'domain': 'FIRM', 'n': 2},
        {'kind': 'spray', 'level': 'warn', 'words': 'A password spray', 'who': '10.0.0.9'},
        {'kind': 'disabled', 'level': 'info', 'words': 'nothing', 'who': 'x'}]
    daemon._slow.pop('helpdesk/win', None)
    H.helpdesk_problems(daemon)
    time.sleep(0.6)       # worked out behind the first ask, as the Domain page does
    got = H.helpdesk_problems(daemon)
    ok('the domain: cleared and replication faults, the rest warnings, info nothing',
       {k: v['level'] for k, v in got.items() if k.startswith('win:')},
       {'win:cleared:dc1': 'bad', 'win:replication:EVIL$': 'bad', 'win:spray:10.0.0.9': 'warn'})
    ok('...in the attack on the domain', H.helpdesk_category_of('win:replication:EVIL$'),
       'domain_attack')
    daemon.winsec_on = lambda: False
    for days, want in ((-2, {'tls:expired': 'bad'}), (9, {'tls:expiring': 'warn'}), (30, {})):
        daemon._slow.pop('helpdesk/tls', None)
        daemon.webroot.cert_days = (lambda n: lambda: n)(days)
        got = H.helpdesk_problems(daemon)
        ok('the dashboard\'s certificate, %d days left' % days,
           {k: v['level'] for k, v in got.items() if k.startswith('tls:')}, want)
    daemon._slow.pop('helpdesk/tls', None)
    daemon.webroot.cert_days = lambda: None
    H.rb_targets = lambda s: [{'enabled': True}]
    H.rb_history = lambda s: [{'ok': False, 'at': time.time(), 'error': 'refused',
                               'targets': [{'name': 'NAS', 'ok': False, 'error': 'refused'}]}]
    ok('the last backup failed: a fault', (H.helpdesk_problems(daemon).get('backup:remote') or {})
       .get('level'), 'bad')
    H.rb_history = lambda s: [{'ok': True, 'at': time.time()}]
    ok('...not once it went', 'backup:remote' in H.helpdesk_problems(daemon), False)
    H.alerts_now = lambda d: [
        {'key': 'selinux:fixable', 'level': 'warn', 'title': 'SELinux refuses', 'says': ''},
        {'key': 'root-parts', 'level': 'warn', 'title': 'Old parts', 'place': 'upgrade'},
        {'key': 'nginx-conf', 'level': 'warn', 'title': 'To do', 'place': 'upgrade'},
        {'key': 'storage:disk:/var', 'level': 'crit', 'title': 'said above'},
        {'key': 'hint', 'level': 'info', 'title': 'no'}]
    got = H.helpdesk_problems(daemon)
    ok('the alerts as they are', sorted(got), ['root-parts', 'selinux:fixable',
                                               'todo:nginx-conf'])
    ok('...SELinux, the parts root installs, the steps by hand',
       [H.helpdesk_category_of(k) for k in sorted(got)], ['updates', 'security', 'updates'])
    daemon.health = real['health']
    daemon.winsec_on = real['winsec_on']
    daemon.win_incidents = real['win_incidents']
    daemon.webroot.cert_days = real['cert_days']
    H.rb_history, H.rb_targets, H.alerts_now = (real['rb_history'], real['rb_targets'],
                                                real['alerts_now'])
    got = H.helpdesk_problems(daemon)
    ok('a fresh isemon with no ISE log: isemon stopped protecting',
       {k: v['level'] for k, v in got.items() if H.helpdesk_category_of(k) == 'protection'},
       {'log:ise': 'bad'})
    ok('...the same key the next minute', sorted(H.helpdesk_problems(daemon)), sorted(got))

    # ------------------------------------------------------------------------
    print('\nThe routes, a full administrator\'s')
    fresh(setup=False)
    daemon.add_user('boss', 'a-long-enough-password', 'fulladmin', by='test')
    daemon.add_user('watcher', 'a-third-long-password', 'readonly', by='test')
    api = isemon.ApiServer(daemon, PORT)
    api.start()
    time.sleep(0.4)

    def call(path, payload=None, session=None):
        req = urllib.request.Request('http://127.0.0.1:%d%s' % (PORT, path),
                                     data=json.dumps(payload).encode() if payload is not None
                                     else None, method='POST' if payload is not None else 'GET')
        req.add_header('X-Isemon-Token', isemon.API_TOKEN)
        req.add_header('Content-Type', 'application/json')
        if session:
            req.add_header('X-Isemon-Session', session)
        try:
            with urllib.request.urlopen(req, timeout=60) as answer:
                return answer.status, json.loads(answer.read().decode() or '{}')
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode() or '{}')
    tok = {n: call('/api/auth/login', {'name': n, 'password': p})[1]['token']
           for n, p in (('boss', 'a-long-enough-password'), ('watcher', 'a-third-long-password'))}
    ok('nobody signed in: nothing', call('/api/helpdesk')[0], 401)
    ok('read only may not look', call('/api/helpdesk', session=tok['watcher'])[0], 403)
    ok('...nor save', call('/api/helpdesk/save', {'settings': {'per_hour': 1}},
                           tok['watcher'])[0], 403)
    ok('...nor raise a test ticket', call('/api/helpdesk/test', {}, tok['watcher'])[0], 403)
    st, got = call('/api/helpdesk', session=tok['boss'])
    ok('a full administrator: off, the trial waiting', (st, got['config']['on'],
                                                       got['config']['trial']), (200, False, True))
    ok('...every category, three on', (len(got['categories']), sorted(
        c for c, v in got['config']['categories'].items() if v['on'])),
       (len(H.HD_CATEGORIES), ['disks', 'domain_attack', 'protection']))
    st, got = call('/api/helpdesk/save', {'settings': {'on': True}}, tok['boss'])
    ok('on with no address: refused, saying why', (st, 'address' in got.get('error', '')),
       (400, True))
    st, got = call('/api/helpdesk/try', {'config': dict(cloud(), on=False)}, tok['boss'])
    ok('Try it with what was typed', (st, got.get('ok')), (200, True))
    st, got = call('/api/helpdesk/save', {'settings': cloud(trial=True)}, tok['boss'])
    ok('saved: the token masked', (st, got['config']['token']), (200, H.HD_MASK))
    st, got = call('/api/helpdesk/lookup', {'what': 'request_types', 'servicedesk_id': '10'},
                   tok['boss'])
    ok('the pickers', (st, [x['id'] for x in got['items']]), (200, ['25', '26']))
    st, got = call('/api/helpdesk/run', {}, tok['boss'])
    ok('a turn now', (st, got['result']['trial']), (200, True))
    st, got = call('/api/helpdesk/test', {}, tok['boss'])
    ok('a test ticket', (st, got['ticket']['key'].startswith('HD-')), (200, True))
    st, got = call('/api/helpdesk/mute', {'key': 'disk:/x', 'until': 0}, tok['boss'])
    ok('muted for good', got.get('muted'), {'disk:/x': 0.0})
    st, got = call('/api/helpdesk/mute', {'key': 'disk:/x', 'until': None}, tok['boss'])
    ok('...and not', got.get('muted'), {})
    st, got = call('/api/helpdesk/sample', {}, tok['boss'])
    ok('the preview', (st, bool(got['ticket']['summary'])), (200, True))
    st, got = call('/api/helpdesk/log', session=tok['boss'])
    ok('the log', (st, any(r['action'] == 'test' for r in got['log'])), (200, True))
    JIRA.fail = (403, {'errorMessages': ['the CAPTCHA wants an answer']})
    st, got = call('/api/helpdesk/lookup', {'what': 'servicedesks'}, tok['boss'])
    ok('Jira refusing a picker: 400, said', (st, '403' in got.get('error', '')), (400, True))
    JIRA.fail = None
    for path in ('/api/helpdesk', '/api/helpdesk/log'):
        ok('the token not in %s' % path, TOKEN in json.dumps(call(path, session=tok['boss'])[1]),
           False)

    print('\nThe command line')
    out = io.StringIO()
    pal = isemon.Palette(colour=False, stream=out)
    args = types.SimpleNamespace(json=False)
    rc = isemon.cmd_helpdesk(args, pal, store)
    ok('isemon --helpdesk', (rc, 'in the trial' in out.getvalue(),
                             'domain_attack' in out.getvalue()), (0, True, True))
    out = io.StringIO()
    pal = isemon.Palette(colour=False, stream=out)
    rc = isemon.cmd_helpdesk_try(args, pal, store)
    ok('isemon --helpdesk-try', (rc, 'who isemon signs in as' in out.getvalue()), (0, True))
    ok('...the token not on the screen', TOKEN in out.getvalue(), False)
    ok('the options are there', all(o in isemon.cli_options() for o in (
        '--helpdesk', '--helpdesk-try')))

    # ------------------------------------------------------------------------
    print('\nThe token nowhere it should not be')
    events = '\n'.join(str(r['detail']) for r in store.db.execute('SELECT detail FROM events'))
    ok('not in the events', TOKEN in events, False)
    ok('not in the daemon\'s log', TOKEN in (state / 'd.log').read_text()
       if (state / 'd.log').exists() else False, False)
    ok('not in the helpdesk\'s log', TOKEN in store.get_meta(H.HD_LOG_KEY), False)
    ok('not in its state', TOKEN in (store.get_meta(H.HD_STATE_KEY) or ''), False)
    ok('not in a ticket', TOKEN in json.dumps([c['body'] for c in JIRA.calls
                                               if not isinstance(c['body'], dict) or
                                               'multipart' not in c['body']]), False)
    ok('not in an attachment', any(TOKEN.encode() in (c['body'] or {}).get('multipart', b'')
                                   for c in JIRA.calls if isinstance(c['body'], dict)), False)
    ok('scrubbed where it would be said', H.helpdesk_scrub('x %s y Authorization: Basic abc'
                                                           % TOKEN, TOKEN),
       'x *** y Authorization: Basic ***')
    api.stop()

    # ------------------------------------------------------------------------
    print('\nOff is nothing, a turn by hand included (1.10.387)')
    fresh(on=False, trial=False)
    got = H.helpdesk_run(store, problems={'router:sync': P()}, force=True)
    ok('a turn by hand while off: refused', 'switched off' in got['error'])
    ok('...and nothing asked of Jira', requests_made(), [])
    ok('...nor a ticket kept', H.helpdesk_state(store).get('tickets') or {}, {})

    print('\nWhat the disks show is what the last look saw (1.10.387)')
    keep = dict(H.STORE_ALERT)
    try:
        H.storage_alerts_take([{'key': 'unrotated', 'level': 'warn', 'title': '1 folder',
                                'says': ''}])
        ok('a problem the look found', [p['key'] for p in H.STORE_ALERT['all']], ['unrotated'])
        H.storage_alerts_take([])
        ok('...gone as soon as a look finds it put right', H.STORE_ALERT['all'], [])
        ok('...and from the band', H.STORE_ALERT['out'], [])
    finally:
        H.STORE_ALERT.clear()
        H.STORE_ALERT.update(keep)
    src = (ROOT / 'isemon.py').read_text()
    ok('every look at the disks feeds the band and the helpdesk',
       'STORE_LAST.update(at=now, out=out)\n        storage_alerts_take(problems)' in src)
    ok('the page and a turn by hand look again',
       'return helpdesk_problems(daemon, fresh=True)' in src and
       'helpdesk_problems(daemon, fresh=force)' in src)

    # ------------------------------------------------------------------------
    print('\nThe page')
    page = (ROOT / 'web' / 'index.php').read_text()
    ok('the pane, a full administrator\'s', 'class="admin-only" data-pane="helpdesk"' in page and
       '<div class="ctl-pane" id="pane-helpdesk" hidden>' in page)
    ok('...opened by showPane', "if (name === 'helpdesk' && typeof loadHelpdesk === 'function') "
       "loadHelpdesk();" in page)
    for name in ('helpdesk', 'helpdesk-log'):
        ok('%s relayed as a read' % name, re.search(r"\$reads = \[.*?'%s'\s*=>" % re.escape(name),
                                                    page, re.S) is not None)
    for name in ('save', 'try', 'lookup', 'sample', 'test', 'run', 'mute', 'forget'):
        ok('helpdesk-%s relayed as a write' % name, "'helpdesk-%s' => '/api/helpdesk/%s'" % (
            name, name) in re.sub(r"\s+=>", ' =>', page))
    ok('the proxy pane has its switch', "'proxy_helpdesk'" in page)
    ok('a kind switched off is counted nowhere and listed only when asked (1.10.387)',
       "return probs.filter(function (p) { return p.verdict !== 'off'; });" in page and
       'probs.concat(HD.showOff ? offs : [])' in page)
    ok('Run a turn now greyed out while off', 'if (!HD.cfg.on) {\n      turn.disabled = true;' in page)
finally:
    try:
        SRV.shutdown()
    except Exception:                                   # noqa: BLE001
        pass

print('\n%d ok, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
