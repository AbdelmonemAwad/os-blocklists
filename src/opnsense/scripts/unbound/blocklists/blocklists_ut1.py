# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-blocklists (https://github.com/AbdelmonemAwad/os-blocklists). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""os-blocklists: UT1's web categories in OPNsense's Unbound blocklist (2026-11-19).

A handler of OPNsense's own blocklists.py (configctl unbound dnsbl), which imports every module of this
folder and merges what each handler gives into /var/unbound/data/dnsbl.json - as Deciso's
os-q-feeds-connector does with its qfeeds_bl.py. It changes none of the owner's Unbound settings and none
of his policies: it adds one policy of its own, for every client, beside his.

It reads only files the plugin wrote: ACTIVE, written by /usr/local/opnsense/scripts/blocklists/categories.py
- the categories applied, the file each reads, the exceptions, and the addresses of the web policies'
users - and, for each archive, DATA/<archive>.domains, one name a line. Each name is given with every subdomain (wildcard), as a UT1 name means; a name in two
chosen categories is given once, by the first of them. The exceptions are the policy's passlist,
(.*\\.)?<name>$ each: OPNsense's module matches it from the start of the name asked for (re.match), so
the $ and the escape keep example.com from passing example.com.evil.net; and a name an exception covers
is not given at all, so this policy holds no entry of its own for it. They apply to this policy only, as
OPNsense's own allowlists do.

THE WEB POLICIES BY USER (2026-11-19): ACTIVE's "users" names, for each archive a policy of the plugin's
blocks, the addresses of the users it holds now (categories.py, from os-useridentity's map). For each such
archive and each family of address, one more policy, its source_nets those addresses, each an address of
its own (/32, /128): OPNsense's module then decides a name of that archive for those clients by it, the
most specific network first - before the policy for every client and before an owner's policy for a
larger network. One policy of Unbound's takes networks of one family and one size only - OPNsense's model
refuses others, and its blocklists.py, which parses each with ip_network() as it is, stops the whole
update at one with host bits - and a handler is not validated, so this keeps that rule itself: a network
of the other family, of more than one address or not written as one is left out, and said in Unbound's
log. Users of the same categories share one policy, so a name is held once for them, not once a user;
each of these policies holds every name of its archive - the memory of that archive again, for each
family that has users. The exceptions apply to them as to the policy for every client. At most NETS
addresses a policy: Unbound's module tries them one by one at every query of a name the policy holds.

Every policy of the plugin's carries a stamp: the SHA-256 of this handler's own source and of the ACTIVE
it read. OPNsense copies a policy into dnsbl.json whole, so categories.py reads there which handler wrote
Unbound's data from which ACTIVE, and knows a rebuild done - or not yet - whatever configctl's answer
said. Their ids share their first four parts (POLICY_PREFIX), by which the plugin's removal knows them.

Every name given is checked as OPNsense's own handler checks one (domain_pattern), and a bare IPv4
address is never given as a name. Never stops the update: a file that is missing, a link, too large or
unreadable is left out, the others given; what cannot be read is said in Unbound's log; and adult is
refused whatever ACTIVE says (decision d2).

SAFE MODE (2026-12-01): where the plugin's self-check (scripts/blocklists/selfcheck.py) switched the web
categories off - a run of it at boot or after an update found OPNsense's blocklist update no longer takes
this handler as it is - the class is no handler OPNsense takes: its base is a plain class (SAFEMODE, read
at import), so OPNsense neither makes nor calls it, and Unbound's blocklist is rebuilt without it, the
owner's own lists as before. A change in how OPNsense makes or calls its handlers - what the self-check
found - then stops nothing of the owner's. Made all the same, it gives nothing. Nor does it stop OPNsense's
update where OPNsense's base class is no longer where it is imported from: OPNsense imports every module of
this folder, an error in one stops the update for all of them, so the import falls back to the same plain
class. The self-check's own look at this handler (selfcheck_unbound.py) sets PROBE in its environment, and
is given the class OPNsense would take where the web categories are on.
"""
import hashlib
import ipaddress
import json
import os
import re
import stat
import syslog

try:
    from . import BaseBlocklistHandler
except ImportError:         # not a handler OPNsense takes, and no error stopping its update: see the top
    BaseBlocklistHandler = object

ACTIVE = '/var/db/os-blocklists/categories/unbound.json'
# the self-check's record: its "off" names the parts it switched off (scripts/blocklists/safemode.py)
SAFEMODE = '/var/db/os-blocklists/selfcheck.json'
# set by the self-check's look at this handler (selfcheck_unbound.py), which looks at it as when switched on
PROBE = 'OS_BLOCKLISTS_SELFCHECK_PROBE'
DATA = '/var/db/os-blocklists/categories'
# this plugin's policies, the same at every update: Unbound's reporting and the plugin's Lookup tab name
# them; the one for every client, and those of the web policies by user, whose ids share its first four parts
POLICY_PREFIX = 'f188da6c-137b-41dd-b504-'
POLICY = POLICY_PREFIX + 'fe5d96a73483'
DESCRIPTION = 'Block Lists: web categories (UT1)'
USERS_DESCRIPTION = 'Block Lists: web policies by user, %s (%s)'
# addresses one policy of the users may hold; the rest are left out. OPNsense's Unbound module tries each
# source network of a policy in turn, for every query of a name the policy holds, whoever asks (its
# _in_network()): on a desktop computer about 0.3 ms at 1,000 addresses, 0.7 ms at 2,048 and 21 ms at
# 65,536, for each policy tried - not measured on a firewall. categories.py (policies.NETS, the same)
# gives no more, and the tab says how many are left out.
NETS = 2048
# the answer OPNsense's own policies give by default (its template: address 0.0.0.0, NXDOMAIN off)
ADDRESS = '0.0.0.0'
RCODE = 'NOERROR'
PRIORITY = 50                   # after OPNsense's own handler (10), as Q-Feeds' is
REFUSED = {'adult'}             # never, whatever ACTIVE says
LIMIT = 256 << 20               # bytes a category's file may have
ID = re.compile(r'^[a-z0-9][a-z0-9_-]{0,63}\Z')
EXCEPTION = re.compile(r'^(?=.{1,253}\Z)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\Z')
# OPNsense 26.7.9's BaseBlocklistHandler.domain_pattern, used where the base class has none
DOMAIN = re.compile(
    r'^(\*\.){,1}(([\da-zA-Z_])([_\w-]{,62})\.){,127}(([\da-zA-Z])[_\w-]{,61})'
    r'?([\da-zA-Z]\.((xn\-\-[a-zA-Z\d]+)|([a-zA-Z\d]{2,})))$'
)


def own_source():
    """This handler's source as read now: a part of its stamp, so a new one is told from an old one."""
    try:
        with open(__file__, 'rb') as handle:
            return handle.read()
    except OSError:
        return b''


def stamp(active):
    """The stamp of a rebuild: SHA-256 of this handler's source, a newline, and ACTIVE's bytes - as
    categories.py computes it from the same files."""
    return hashlib.sha256(own_source() + b'\n' + active).hexdigest()


def log(priority, message):
    try:
        syslog.syslog(priority, 'blocklist: os-blocklists categories: %s' % message)
    except Exception:
        pass


def switched_off():
    """Whether the self-check switched the web categories off (SAFEMODE's "off" holds "categories")."""
    try:
        with open(SAFEMODE, encoding='utf-8') as handle:
            parts = json.load(handle).get('off')
    except (OSError, ValueError, AttributeError):
        return False
    return isinstance(parts, dict) and isinstance(parts.get('categories'), dict)


# switched off by the self-check: no handler OPNsense takes (see the top)
if switched_off() and not os.environ.get(PROBE):
    BaseBlocklistHandler = object


def users_policy(archive, family):
    """The id of the policy of an archive's users of one family ('4', '6'): the same at every update, and
    beginning with POLICY_PREFIX as the plugin's policy for every client does."""
    return POLICY_PREFIX + hashlib.sha256(('users/%s/%s' % (archive, family)).encode()).hexdigest()[:12]


def read_users(given):
    """{archive: {'categories': [id], 'nets': {'4': [...], '6': [...]}}} from ACTIVE's "users", each
    checked: an archive by name and not refused, a category by name, and each network one address of its
    family, written as OPNsense's blocklists.py will parse it (ip_network(), strict); what is not, left out
    and said."""
    users = {}
    for archive, item in (sorted(given.items()) if isinstance(given, dict) else []):
        if not (isinstance(archive, str) and ID.match(archive)) or not isinstance(item, dict):
            log(syslog.LOG_ERR, 'the users of a category left out: not a name (%r)' % (archive,))
            continue
        cids = [c for c in (item.get('categories') if isinstance(item.get('categories'), list) else [])
                if isinstance(c, str) and ID.match(c)]
        if archive in REFUSED or any(c in REFUSED for c in cids):
            log(syslog.LOG_ERR, 'the users of %s left out: it cannot be chosen' % archive)
            continue
        nets, given_nets = {}, item.get('nets') if isinstance(item.get('nets'), dict) else {}
        for family, version in (('4', 4), ('6', 6)):
            good = []
            for net in (given_nets.get(family) if isinstance(given_nets.get(family), list) else []):
                try:
                    network = ipaddress.ip_network(net) if isinstance(net, str) else None
                except ValueError:
                    network = None
                if network is None or network.version != version or network.num_addresses != 1 or str(network) != net:
                    log(syslog.LOG_ERR, 'a network of the users of %s left out: not one address of IPv%d (%r)'
                        % (archive, version, net))
                    continue
                if net not in good:
                    good.append(net)
            if len(good) > NETS:
                log(syslog.LOG_ERR, 'the users of %s: %d addresses of IPv%d, the first %d given' % (archive, len(good), version, NETS))
                good = good[:NETS]
            if good:
                nets[family] = good
        if nets and cids:
            users[archive] = {'categories': cids, 'nets': nets}
    return users


def read_active(path):
    """({category: archive}, [exception], users, stamp) from ACTIVE, each checked (users: read_users());
    nothing where it is missing, a link or not what categories.py writes."""
    try:
        if os.path.islink(path):
            raise ValueError('a link, not a file')
        with open(path, 'rb') as handle:
            raw = handle.read()
        data = json.loads(raw.decode('utf-8'))
    except FileNotFoundError:
        return {}, [], {}, ''
    except (OSError, ValueError) as e:
        log(syslog.LOG_ERR, '%s not read: %s' % (path, e))
        return {}, [], {}, ''
    if not isinstance(data, dict):
        return {}, [], {}, ''
    categories = {}
    given = data.get('categories')
    for cid, archive in (given.items() if isinstance(given, dict) else []):
        if not (isinstance(cid, str) and isinstance(archive, str) and ID.match(cid) and ID.match(archive)):
            log(syslog.LOG_ERR, 'a category left out: not a name (%r)' % (cid,))
            continue
        if cid in REFUSED or archive in REFUSED:
            log(syslog.LOG_ERR, '%s left out: it cannot be chosen' % cid)
            continue
        categories[cid] = archive
    exceptions = []
    given = data.get('exceptions')
    for name in (given if isinstance(given, list) else []):
        name = name.strip().lower().rstrip('.') if isinstance(name, str) else ''
        if EXCEPTION.match(name) and name not in exceptions:
            exceptions.append(name)
    return categories, exceptions, read_users(data.get('users')), stamp(raw)


def passlist(exceptions):
    """The policy's passlist: (.*\\.)?<name>$ for each exception - the name and every subdomain, and
    nothing that only begins with it - or '' where there is none."""
    text = '|'.join('(.*\\.)?%s$' % re.escape(name) for name in exceptions)
    try:
        re.compile(text, re.IGNORECASE)
    except re.error as e:
        log(syslog.LOG_ERR, 'exceptions left out: %s' % e)
        return ''
    return text


def address(name):
    """Whether a line is a bare IPv4 address, which a UT1 domains file may hold and DNS cannot use."""
    try:
        ipaddress.IPv4Address(name)
        return True
    except ValueError:
        return False


def covered(name, exceptions):
    """Whether an exception covers a name: the name itself, or a parent of it."""
    labels = name.split('.')
    return any('.'.join(labels[i:]) in exceptions for i in range(len(labels)))


class UT1BlocklistHandler(BaseBlocklistHandler):
    def __init__(self):
        self.categories, self.exceptions, self.users, self.stamp = {}, [], {}, ''
        try:
            super().__init__(ACTIVE)
        except Exception as e:      # an interface of OPNsense's that changed: this handler gives nothing
            log(syslog.LOG_ERR, 'not started: %s' % e)
            self.categories, self.exceptions, self.users, self.stamp = {}, [], {}, ''
        if switched_off():
            log(syslog.LOG_NOTICE, 'nothing given: switched off by the self-check of os-blocklists')
            self.categories, self.exceptions, self.users, self.stamp = {}, [], {}, ''
        self.priority = PRIORITY

    def _load_config(self):
        """ACTIVE, a JSON file of the plugin's, read instead of the INI file the base class reads."""
        try:
            self.categories, self.exceptions, self.users, self.stamp = read_active(self.config)
        except Exception as e:
            log(syslog.LOG_ERR, '%s not read: %s' % (self.config, e))
            self.categories, self.exceptions, self.users, self.stamp = {}, [], {}, ''

    def users_policies(self, archive):
        """[(policy id, family)] of an archive's users, IPv4's first."""
        nets = self.users.get(archive, {}).get('nets', {})
        return [(users_policy(archive, family), family) for family in ('4', '6') if nets.get(family)]

    def get_policies(self):
        if not self.categories and not self.users:
            return []
        try:
            text = passlist(self.exceptions)
            policies = []
            if self.categories:
                policies.append({
                    'id': POLICY,
                    'source_nets': [],
                    'address': ADDRESS,
                    'rcode': RCODE,
                    'description': DESCRIPTION,
                    'passlist': text,
                    # which handler wrote it from which ACTIVE: categories.py reads it in dnsbl.json
                    'stamp': self.stamp,
                })
            for archive in sorted(self.users):
                item = self.users[archive]
                for pid, family in self.users_policies(archive):
                    policies.append({
                        'id': pid,
                        'source_nets': list(item['nets'][family]),
                        'address': ADDRESS,
                        'rcode': RCODE,
                        'description': USERS_DESCRIPTION % (', '.join(item['categories']), 'IPv' + family),
                        'passlist': text,
                        'stamp': self.stamp,
                    })
            return policies
        except Exception as e:
            log(syslog.LOG_ERR, 'no policy: %s' % e)
            return []

    def blocklists_iter(self):
        """(name, policy, {'bl': 'ut1_<category>', 'wildcard': True}) for each name of each category
        applied: for every client, each name once; for the users of an archive, each of its names for
        each of its policies. A file is read once, for all of them; one that cannot be read is left out,
        the others given."""
        if not self.categories and not self.users:
            return
        pattern = getattr(self, 'domain_pattern', None) or DOMAIN
        excepted = set(self.exceptions)
        archives = {}
        for cid in sorted(self.categories):
            archives.setdefault(self.categories[cid], []).append(cid)
        order = sorted(archives.items(), key=lambda item: item[1][0])
        order += [(archive, None) for archive in sorted(self.users) if archive not in archives]
        seen = set()
        for archive, cids in order:
            everyone = cids is not None
            cids = cids or self.users[archive]['categories']
            meta, given = {'bl': 'ut1_' + cids[0], 'wildcard': True}, 0
            theirs = [pid for pid, _family in self.users_policies(archive)]
            mine = set()            # each name once for the users' policies of this archive too
            path = os.path.join(DATA, archive + '.domains')
            try:
                info = os.lstat(path)
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError('not a plain file')
                if info.st_size > LIMIT:
                    raise ValueError('larger than %d MB' % (LIMIT >> 20))
                with open(path, encoding='utf-8', errors='replace') as handle:
                    for line in handle:
                        name = line.strip().lower()
                        if name.startswith('*.'):
                            name = name[2:]
                        if not name or len(name) > 253 or not pattern.match(name) or address(name):
                            continue
                        if excepted and covered(name, excepted):
                            continue
                        if everyone and name not in seen:
                            seen.add(name)
                            given += 1
                            yield name, POLICY, dict(meta)
                        if theirs and name not in mine:
                            mine.add(name)
                            for pid in theirs:
                                yield name, pid, dict(meta)
            except Exception as e:
                log(syslog.LOG_ERR, '%s (%s) left out after %d names: %s' % (archive, ', '.join(cids), given, e))
                continue
            if everyone:
                log(syslog.LOG_NOTICE, '%s: %d names' % (', '.join(cids), given))
            if theirs:
                log(syslog.LOG_NOTICE, '%s: the names for the web policies by user, %d policies' % (', '.join(cids), len(theirs)))
