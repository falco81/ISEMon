# Active Directory groups: how a role is worked out (1.10.388)

A person from Active Directory signs in here with a password, with Windows
(Kerberos) or with a certificate, and gets the role of the first group they are
in, in this order:

1. **Full administrator**: Settings → Active Directory → *The group that may change everything*
2. **Bans**: *The group that may ban and let back in*
3. **Read only**: *The group that may only look*

Each one may name several groups, separated by `;`, by their whole
distinguished name or by their own name only (`ISE Admins`), in any case.

## What is asked of the directory

| | Until 1.10.387 | Since 1.10.388 |
|---|---|---|
| Direct groups | `memberOf`, read with the account | the same |
| Nested groups | one search of the **whole base**: every group with the person in its chain of members (`member:1.2.840.113556.1.4.1941:=<person>`) | for each group a role is given by, one question of **the person's own entry** (scope base, `memberOf:1.2.840.113556.1.4.1941:=<group>`), in the roles' order, the first yes deciding |
| Cost | the domain controller walks the chain of every group in the domain, seconds with thousands of groups, at every sign-in | milliseconds, however many groups the domain has |

A role's group written as a name is looked up once (the groups of that name
under the base) and the answer kept for five minutes; nothing about who is in
it is kept, so taking somebody out of a group counts at their next sign-in and
at the recheck of who is signed in (*Ask about signed-in people again every (min)*).

## The same answer as before

`test/fixes388_adgroups.py` asks both ways on the same directory and holds
them to the same answer:

- directly in a group, and nested four levels down across OUs;
- a loop of groups (A in B, B in A), with no endless walk;
- in two roles' groups: the first role wins;
- in none: refused;
- a group named by its name or its distinguished name, in another case;
- `( ) *` and diacritics in a group's name;
- a group outside the base: counted when `memberOf` says so directly, and
  not through nesting - as the search under the base did not;
- nesting switched off: `memberOf` only, nothing more asked;
- the directory not answering about nesting: refused unless the direct
  groups give a role - never let in.

**The primary group** (normally *Domain Users*) is in neither `memberOf` nor
`member`, so the chain never reaches it - before or now. Naming *Domain Users*,
or a group *Domain Users* is put in, for a role gives that role to nobody
through it. That is unchanged on purpose: counting it would let in people who
cannot sign in today.

## Every group, for the accounts page

The accounts page shows every group somebody is in. That list is no longer
asked for while they sign in: it is asked after they are in, on a thread of
its own, and written to their account; the list known before is kept
meanwhile. With nesting off it is their `memberOf`, written at the sign-in
as before.

Settings → Active Directory: its check and *Find the groups*
still ask for everything: somebody looking at them is waiting for that answer.
