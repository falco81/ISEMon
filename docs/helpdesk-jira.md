# The helpdesk: what is wrong as tickets in Jira (Settings → Helpdesk (Jira), 1.10.386)

isemon raises what it sees wrong with itself as tickets in **Jira Service Management** - Jira
Cloud or Jira Data Center / Server. A problem has **one ticket while it lasts**, is commented
while it lasts (as set) and is commented and moved to *Resolved* (as set) when it has been over
long enough. Every part of it is a setting, so the helpdesk is never flooded with false alarms,
and **only the most severe kinds go to Jira by default**.

**It is off by default, and nothing is sent until it is switched on.** While it is off the
daemon does not even work out what would be sent. The first time it is switched on it is the
**trial**: every turn runs as it would, the log says what it would raise, comment and close -
and nothing goes to Jira. Switched to *Live*, what the trial noted is raised for real.

The code: the section *The helpdesk* of `isemon.py` (`helpdesk_*`, `HdJira`, `HD_*`), the routes
in `helpdesk_route`, the command line in `cmd_helpdesk` / `cmd_helpdesk_try`; the pane at the
end of the Settings scripts of `web/index.php` (`loadHelpdesk`). Tests:
`test/fixes386_helpdesk.py`, with a Jira of its own in both shapes (Cloud and Data Center).

## Where the problems come from

`helpdesk_problems(daemon)` - out of what isemon already works out for its pages, never a new
walk of a table every minute. Each problem has a **key that stays the same for as long as the
problem lasts**: it is what its ticket is found by.

| Key | From | Level |
|---|---|---|
| `db:open` | the header's verdict (`Daemon.health`): *the database is not open* | fault |
| `db:writes` | *the database is refusing writes* | fault |
| `log:ise` | *no ISE log is set up*, *no ISE log is there*, *the ISE log cannot be read* | fault |
| `router:sync` | *the firewall is out of sync* | fault |
| `disk:<mount>`, `storage:<key>` | *Disk and logs* (`storage_health`, looked at behind every half hour) | crit a fault, warn a warning |
| `win:cleared:<who>`, `win:replication:<who>` | the domain's incidents of the last 24 hours (`Daemon.win_incidents`, worked out behind every ten minutes, only where the domain is read) | fault |
| `win:<kind>:<who>` | the other incidents of the domain - a spray, brute force, lockouts, a group that runs the domain, RC4... | warning |
| `tls:expired`, `tls:expiring` | the dashboard's own certificate (`WebRoot.cert_days`, once an hour): run out, or within 14 days | fault, warning |
| `backup:remote` | the last backup to other machines failed | fault |
| `selinux:…`, `root-parts`, `todo:<key>` | the alerts every page carries (`alerts_now`), as they are | as they are |

The header gives one verdict, worst first: while the database is shut, a missing ISE log is not
said until the database is open again.

Each problem falls in a **category** by its key. The owner's rule is that only the most severe
go to Jira as it comes:

| Category | Keys | Default |
|---|---|---|
| isemon stopped protecting | `db:`, `log:`, `router:` | **on**, faults, after 15 min (the database after 10), Highest |
| An attack on the domain | `win:cleared:`, `win:replication:` | **on**, faults, at once, Highest |
| Disks | `disk:`, `storage:` | **on**, faults, after 30 min, High |
| What the domain says | the other `win:` | off, warnings too, after 60 min, Medium |
| The dashboard's certificate | `tls:` | off, warnings too, after 60 min, High |
| Backups | `backup:` | off, faults, after 60 min, High |
| Security | `selinux:` | off |
| Updates | `upgrade:`, `root-parts`, `todo:` | off |
| Anything else | the rest | off |

The work is a thread behind the daemon's loop (`Daemon.behind('helpdesk')` →
`helpdesk_tick`), at most once a minute; what it raises in it never holds up the reading of the
logs, and an error in it is a line of the daemon's log, not a stop.

## Connection

| Setting | |
|---|---|
| Which Jira | **Cloud** (`https://firm.atlassian.net`) or **Data Center** (`https://jira.firm.cz[/jira]`, with its context path) |
| Signing in | *User and token* - `Authorization: Basic` with the account's e-mail and an API token (Cloud, made at id.atlassian.com → Security → API tokens) or a user and password (Data Center where basic sign-in is allowed); *Personal access token* - `Authorization: Bearer` (Data Center 8.14+, or an OAuth / service account token) |
| The token | kept **sealed** in the database (`seal_secret`, as the other passwords isemon keeps); never shown again, never in a log, an event, a ticket or an answer of the API - the page and the command line see `••••••••`, and the mask sent back keeps the token there is |
| TLS | its certificate checked (off only for a test); a CA of your own (PEM) for Data Center behind the firm's CA; a timeout |
| The proxy | *Settings → Proxy*, its own switch `proxy_helpdesk` (off by default), as every other way isemon reaches the web ([proxy.md](proxy.md)) |
| A ticket is | a **service desk request** (`POST /rest/servicedeskapi/request`: the service desk and its request type, *Load from Jira* reads both; raised on behalf of a customer, participants) or a **Jira issue** (`POST /rest/api/2/issue`: the project and the issue type, read from Jira) |
| Assignee, labels, components | on every ticket; the assignee an `accountId` on Cloud, a username on Data Center |
| A label of the problem | `isemon-<12 hex>` (of the problem's key and the site tag) on each ticket - the dedupe below finds it |
| Set the priority | off where the request type's form or the screen has no priority |
| Other fields (JSON) | merged into each ticket's fields - `{"customfield_10010": {"id": "10200"}}`; *Show the fields of the request type* lists their ids and values |

*Try the connection* asks step by step: `GET /rest/api/2/serverInfo` (what Jira it is - and
whether it is the variant set), `GET /rest/api/2/myself` (who isemon signs in as), the service
desks (and the request types of the one chosen) or the projects. Each step says what Jira
answered: 401 the user or the token, 403 a missing permission (or the CAPTCHA of Data Center
after wrong passwords), 404 not there or not visible to the account.

A request type whose form has no priority, labels or components: the request is made again
without them, and they are put on the issue after it (`PUT /rest/api/2/issue/<key>`) where the
account may edit it.

## What is sent

Each category: **on or off**; the **level** - only faults, or warnings too; **lasts at least**
(minutes, counted from when isemon first saw it); the **priority**; a comment every N hours (0:
as in Floods); **close when over**; its own labels.

**Never sent**: words - a problem whose key, title or text holds one of them is never raised.
**Muted**: a problem muted on the Overview for a day or for good; unmuted there or on *What is
sent*.

## Routing

Rules looked at in order; the first that matches decides. A rule matches by **categories**
(none: any), **level** and **words in it**; it either **leaves the problem out** or sends it
elsewhere - another service desk and request type (or project and issue type), priority,
assignee, labels, components. A problem no rule matches goes as set in Connection.

## Floods

| Setting | Default | |
|---|---|---|
| Limits | 3 an hour, 10 a day | new tickets at most - the rest wait (faults first, then the oldest) and are raised when there is room, if they still last; comments and closing are not counted |
| A storm | more than 4 within 10 min | one ticket that lists them all (`isemon-storm`), closed when every one of them is over - the network, the database, a disk is one cause |
| Quiet hours | off (22-7) | no new ticket then - it waits; the whole weekend as set; faults may go through |
| Held in maintenance | on | while isemon is in maintenance (*Upgrades*, `maintenance_now`), nothing new is raised |
| While it lasts | a comment every 24 h | internal (or public) comments - "still there" |
| A ticket closed in Jira | left closed | closed by a person while the problem lasts: no comments, not raised again until it is over and back |
| Look for it first | on | before a new ticket, Jira is asked (JQL `labels = "isemon-…" AND statusCategory != Done` - Cloud `/rest/api/3/search/jql`, Data Center `/rest/api/2/search`) for an open one with the problem's label - taken over, not raised twice (a state lost, a database put back) |
| When it is over | after 30 min, comment and move | not at once: a problem that comes and goes would close and open tickets all day; the transition by its name, the status it goes to or its number (`Resolve`), a resolution as set; or only a comment, or nothing |
| Back again | within 24 h | the same ticket, commented "it is back" and moved back (*Reopen*) as set - not a new one |

Jira refusing or out of reach: the turn stops, the log and the pane say it, an event `helpdesk`
(warn) the first time and every sixth; Jira is not asked again for 5 minutes, doubling to an
hour (or as its `Retry-After` says for 429).

## Texts

**Language**: English, Czech - or **both** in one ticket (the description in Czech, a line
`----`, then in English; the summary in Czech, or "Czech / English" as set). Each language has
its own **summary** and **description** (`summary`, `description` - English; `summary_cs`,
`description_cs` - Czech), with what is between braces put in, in that language. Comments
("still there", "it is back", "it is over") are in the ticket's language(s).

**Form**: plain text, or **Jira wiki markup** - `h4.` headings and the facts and the details as
`||label|value|` tables. The preview shows it as Jira shows it, or as sent.

| Put in | |
|---|---|
| `{title}` `{said}` | the problem in one line, what isemon says of it |
| `{howto}` | what to do - a hint of its kind (the database, the ISE logs, the firewall, the Domain page, Disk and logs...) |
| `{facts}` | the category, level, node, since, how long, the site, isemon's version and the problem's key |
| `{details}` | what isemon knows of it: who and the domain of an incident, the disk, the days left of the certificate, the error of the backup |
| `{link}` `{url}` | *Open in isemon:* and the address of its pane, the address only - only where isemon knows its own address (the name of its ACME certificate); else nothing, rather than a guess |
| `{category}` `{level}` `{node}` `{since}` `{duration}` `{site}` `{version}` `{key}` `{route}` | each alone |

*Start from* puts one of three in the language shown: **Detailed**, **Short** (the problem and
the link), **For the helpdesk** (what to do first, the facts after). A summary is cut at 250
characters, a description at 30 000.

**The log as an attachment** (`attach_log`, on): each new ticket gets a text file
`isemon-<problem>-<time>.log` - the ticket's text, then the warnings and faults of isemon's
events of the last 24 hours. At most `attach_max_kb` (512) kB. With `attach_comments` a fresh log
goes with each "still there" too. A request's file goes through its service desk
(`attachTemporaryFile`, then the request's attachment), else - or where that is refused - on the
issue (`POST /rest/api/2/issue/<key>/attachments`, `X-Atlassian-Token: no-check`). A file that
cannot be attached is said in the log; the ticket stays.

**Never in a ticket or its file**: the token, an `Authorization: Bearer|Basic …` header
(masked), a private key (left out).

A **site tag** goes into the problem's label - two installations raising into one Jira never
take each other's tickets.

## Overview, log, test

The **Overview** lists every problem now with what it gets - its ticket, *waits N min*, held by
the limit or the quiet hours, not sent (its category off, only faults), muted, left out - and
why; Mute a day, for good, Unmute; Forget (isemon forgets the ticket, Jira untouched). The
tickets open, *Run a turn now* and *Raise a test ticket* (a real ticket saying it is a test,
labelled `isemon-test`, whatever the trial and the limits). The **Log** keeps the last 400
actions: raised, commented, closed, back, found, left closed, errors and, in the trial, what it
would do. Each ticket raised is an event `helpdesk` too; each change of the settings an event
`settings`.

The pane has its own **Save**: the helpdesk's settings are one object of their own, not settings
of isemon.conf.

## The API and the command line

    GET  /api/helpdesk                       the settings (the token masked), what each problem
                                             gets, the tickets, the limits used, the log
    POST /api/helpdesk/save {settings}       only what is sent is changed
    POST /api/helpdesk/try {config?}         the connection tried (with what was typed, unsaved)
    POST /api/helpdesk/lookup {what: servicedesks|request_types|fields|projects|issue_types|
                               priorities, ...}
    POST /api/helpdesk/sample {settings?, key?}  a ticket as it would be
    POST /api/helpdesk/test | run | mute {key, until} | forget {key}
    GET  /api/helpdesk/log

A full administrator's, every one (a read only account gets 403). The page relays them as
`helpdesk`, `helpdesk-log` (reads) and `helpdesk-save`, `-try`, `-lookup`, `-sample`, `-test`,
`-run`, `-mute`, `-forget` (writes).

On the command line, as root: `isemon --helpdesk` (on or not, where tickets go, the limits used,
what each problem gets now, the tickets open) and `isemon --helpdesk-try` (the connection tried,
nothing raised); each with `--json`.

## Kept where

`meta` `helpdesk:config` (the settings, the token sealed), `helpdesk:state` (which problem has
which ticket, when each was first seen, the times tickets were raised for the limits, those
closed for *back again*), `helpdesk:log` - in every backup of the database, so a database put
back carries on where it was. Not in *Export and import* (set it up again there, or put the
database back).
