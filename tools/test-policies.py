#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-blocklists (https://github.com/AbdelmonemAwad/os-blocklists). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""The web policies by user: policies.py, the Unbound handler's policies of the users,
categories.py giving them to Unbound, and sni_cut.py - against os-useridentity's map and groups written
here as it writes them, a config.xml with its rows, UT1's server, OPNsense's blocklists.py and Unbound
module (the categories test's stand-ins, and a matcher that knows the client's address), Suricata's
eve.json, pf, ifconfig, os-xgs-npu's hwdrop and the system log stood in for. No OPNsense, no root:

    python3 tools/test-policies.py

The first test: two users on two devices, the first blocked from a category by DNS and by SNI, the
second let through. Then who a policy holds - a group's users and a user's, by os-useridentity's rows, its
user rows still where its groups cannot be read - and who it never does: an address os-useridentity marks
shared, a mapping past its expiry, an address of the firewall's or one it depends on (a gateway, a DNS
server, a forwarding server of Unbound, a dynamic gateway - a VPN peer of any address none), a row switched
off there, a policy switched off, the switch or Block Lists off, os-useridentity off, not installed or its
map unreadable. Unbound: one policy for each archive and family of address, ahead of the one for every
client and of an owner's policy for a larger network - his exact entry with his allowlist excepted - the
exceptions anchored, nothing but single addresses given as networks, NETS of them at most and the rest
counted, adult refused, every policy stamped, and the rebuild done only when every one of them is; a held
user's question forwarded by its domain controller not held, and the tab's warning where Unbound sends
nothing to a domain controller. categories.py: the policies' categories fetched and kept, a rebuild only
when the addresses change, those of a category for every client left out, all of it taken out when the
policies or Block Lists are off. sni_cut.py: a connection cut by the name its client asks for and only
where a policy holds that client for it - not a line older than the mapping, not an end of the firewall's,
not a name an exception covers; a user with the firewall's web GUI open cut all the same, the GUI's own
connection never - dropped in hardware first, one line in the system log naming the user only where
os-useridentity says so; the log read from its end when turned on, its rotation, the budget of a reading,
the TLS log without the server name; the Intrusion Detection seeing the users after NAT, said from its
settings and from the lines it logs, IPv6 cut all the same. The removers taking a policy of the users out
of Unbound. Documentation addresses throughout.
"""
import importlib.util
import io
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, 'src')

# the categories test's stand-ins - OPNsense's BaseBlocklistHandler and blocklists.py's merge, UT1's
# server, an archive - taken from it, not copied; it puts the scripts' folder on the path
_spec = importlib.util.spec_from_file_location('test_categories', os.path.join(HERE, 'test-categories.py'))
tc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tc)
categories = tc.categories
import ids_list     # noqa: E402
import ja4_cut      # noqa: E402
import policies     # noqa: E402
import sni_cut      # noqa: E402

FAILED = []
CHECKS = [0]

G_STAFF = '11111111-1111-4111-8111-111111111111'     # os-useridentity's group row Staff
G_SALES = '22222222-2222-4222-8222-222222222222'     # its group row Sales, switched off there
U_GRACE = '33333333-3333-4333-8333-333333333333'     # its user row grace
P_STAFF = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'     # a policy: Staff, no gambling
P_GRACE = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'     # a policy: grace, no games
P_OFF = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'       # a policy switched off: Staff, no phishing
P_SALES = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'     # a policy of Sales, switched off in User Identity

ROWS = {
    P_STAFF: ('1', 'Staff: no gambling', G_STAFF, 'gambling'),
    P_GRACE: ('1', 'Grace: no games', U_GRACE, 'games'),
    P_OFF: ('0', 'Staff: no phishing', G_STAFF, 'phishing'),
    P_SALES: ('1', 'Sales: no gambling', G_SALES, 'gambling'),
}

CONFIG = '''<opnsense>
<system><webgui><protocol>https</protocol><port>443</port></webgui><ssh><port>22</port></ssh></system>
<interfaces><wan><if>igb0</if><ipaddr>dhcp</ipaddr></wan><lan><if>igb1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
<opt1><if>igb2</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><gateway>WAN2_GW</gateway></opt1></interfaces>
{extra}
<OPNsense>
<BlockLists><general><enabled>{enabled}</enabled><refresh>h2</refresh><categories>{general}</categories>
<exceptions>{exceptions}</exceptions><policies>{on}</policies></general>
<policies>{rows}</policies></BlockLists>
<UserIdentity><general><enabled>{ui}</enabled><lifetime>480</lifetime><log_names>{names}</log_names>{identity}</general>
<groups><group uuid="''' + G_STAFF + '''"><enabled>1</enabled><name>Staff</name><alias>uid_staff</alias></group>
<group uuid="''' + G_SALES + '''"><enabled>0</enabled><name>Sales</name><alias>uid_sales</alias></group></groups>
<users><user uuid="''' + U_GRACE + '''"><enabled>1</enabled><name>Grace</name><alias>uid_grace</alias></user></users>
</UserIdentity>
<unboundplus><general><enabled>1</enabled></general>{unbound}</unboundplus>
<IDS><general><enabled>{ids}</enabled><interfaces>{listen}</interfaces><eveLog><tls><enable>{tls}</enable><extended>{extended}</extended>
<custom>{custom}</custom></tls></eveLog></general></IDS>
</OPNsense></opnsense>
'''

# the firewall's interfaces as FreeBSD's ifconfig -a writes them: its WAN (the address its outbound NAT
# gives), its LAN, IPv4 and IPv6, and the loopback
IFCONFIG = '''igb0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 198.51.100.2 netmask 0xffffff00 broadcast 198.51.100.255
igb1: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255
\tinet6 2001:db8::1 prefixlen 64
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
'''

GAMBLING = b'casino.example\nbet.example\n'
GAMES = b'play.example\n'


def check(ok, what):
    CHECKS[0] += 1
    if not ok:
        FAILED.append(what)
        print('FAIL ' + what)


def write(path, text):
    with open(path, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(text)


def config_text(on='1', enabled='1', ui='1', names='0', general='', exceptions='safe.casino.example',
                ids='1', tls='1', extended='1', custom='', rows=None, listen='lan', extra='', identity='', unbound=''):
    """config.xml: the policies, User Identity's rows, Unbound and the Intrusion Detection (listening on
    LAN unless listen says otherwise); extra, identity and unbound put in as they are, at the top, in User
    Identity's general and in Unbound's settings."""
    rows = ROWS if rows is None else rows
    body = ''.join('<policy uuid="%s"><enabled>%s</enabled><description>%s</description><users>%s</users>'
                   '<categories>%s</categories></policy>' % (uuid, *row) for uuid, row in rows.items())
    return CONFIG.format(on=on, enabled=enabled, ui=ui, names=names, general=general, exceptions=exceptions,
                         ids=ids, tls=tls, extended=extended, custom=custom, rows=body, listen=listen, extra=extra,
                         identity=identity, unbound=unbound)


def entry(user, now, first=None, expires=None, others=None):
    """One address of os-useridentity's map, as its engine.py writes it."""
    first = now - 300 if first is None else first
    return {'user': user, 'domain': 'EXAMPLE', 'source': '192.0.2.250', 'event': 4768, 'first': first,
            'last': first, 'expires': now + 3600 if expires is None else expires, 'mac': '', 'others': others or {}}


def identity_map(now):
    """os-useridentity's map.json: alice on two devices' addresses (IPv4, IPv6), bob, grace; carol on an
    address another user had within the lifetime (shared); erin's mapping past its expiry; frank, who has
    the firewall's web GUI open; heidi in Sales; ivan with another user past the lifetime (not shared); the
    firewall's own address; a key that is no address."""
    return {'version': 1, 'writer': 'minute', 'saved': now, 'map': {
        '192.0.2.10': entry('alice', now), '2001:db8::10': entry('alice', now), '192.0.2.11': entry('bob', now),
        '192.0.2.12': entry('carol', now, others={'dave': now - 60}), '192.0.2.13': entry('erin', now, expires=now - 1),
        '192.0.2.14': entry('grace', now), '192.0.2.15': entry('heidi', now), '192.0.2.30': entry('frank', now),
        '192.0.2.16': entry('ivan', now, others={'judy': now - 480 * 60 - 5}), '192.0.2.1': entry('mallory', now),
        'not-an-address': entry('x', now),
    }}


GROUPS = {'users': {'alice': {'in': ['staff'], 'found': True, 'at': 0}, 'bob': {'in': [], 'found': True, 'at': 0},
                    'carol': {'in': ['staff']}, 'frank': {'in': ['staff']}, 'heidi': {'in': ['sales']},
                    'ivan': {'in': ['staff']}, 'mallory': {'in': ['staff']}}}


def identity(tmp, now, data=None, groups=None):
    """os-useridentity installed (its scripts' folder) and its files written; returns their folder."""
    state = os.path.join(tmp, 'useridentity')
    os.makedirs(state, exist_ok=True)
    os.makedirs(os.path.join(tmp, 'scripts-useridentity'), exist_ok=True)
    policies.IDENTITY_SCRIPTS = os.path.join(tmp, 'scripts-useridentity')
    policies.MAP = os.path.join(state, 'map.json')
    policies.GROUPS = os.path.join(state, 'groups.json')
    write(policies.MAP, json.dumps(identity_map(now) if data is None else data))
    write(policies.GROUPS, json.dumps(GROUPS if groups is None else groups))
    return state


def root_of(text):
    import xml.etree.ElementTree as ET
    return ET.fromstring(text)


def decide(merged, name, client):
    """What OPNsense 26.7.9's Unbound module answers a query of `name` from `client`: the id of the policy
    that blocks it, or False - its DNSBL.policy_match() (unbound-dnsbl/lib/dnsbl.py L123-171) condensed,
    with _in_network() (L107-121) and ModuleContext.set_config()'s passlist (lib/__init__.py L137-170): the
    name, then each name above it through wildcard entries; at each, the entries in the order of the
    policies, the first whose policy covers the client deciding - its passlist lets the name through - and
    one that does not cover it passed over."""
    data, config = merged['data'], merged['config']
    domain = sub = name.rstrip('.').lower()
    address = ipaddress.ip_address(client)
    while True:
        for meta in data.get(sub, []):
            if sub == domain or meta.get('wildcard'):
                policy = config.get(str(meta.get('idx')))
                if not policy:
                    return False
                nets = policy.get('source_nets') or []
                if nets and not any(address in ipaddress.ip_network(n, False) for n in nets):
                    continue
                if policy.get('passlist') and re.compile(policy['passlist'], re.IGNORECASE).match(domain):
                    return False
                return policy['id']
        if '.' not in sub or not config['general']['has_wildcards']:
            return False
        sub = sub.split('.', maxsplit=1)[1]


def policies_tests(tmp):
    now = int(time.time())
    identity(tmp, now)
    ids_list.ifconfig_text = lambda: IFCONFIG
    root = root_of(config_text())
    conf = policies.read(root)
    check(conf['on'] and conf['switch'] and [r['uuid'] for r in conf['rows']] == [P_STAFF, P_GRACE, P_OFF, P_SALES]
          and conf['rows'][0] == {'uuid': P_STAFF, 'enabled': True, 'description': 'Staff: no gambling',
                                  'users': [G_STAFF], 'categories': ['gambling']},
          'read: the switch, and each policy - its users by uuid, its categories by id: %r' % (conf['rows'][:1],))
    rows = conf['identity']['rows']
    check(conf['identity']['installed'] and conf['identity']['enabled'] and conf['identity']['lifetime'] == 480 * 60
          and rows[G_STAFF] == {'kind': 'group', 'name': 'Staff', 'key': 'staff', 'alias': 'uid_staff', 'enabled': True}
          and rows[U_GRACE]['kind'] == 'user' and rows[G_SALES]['enabled'] is False,
          'read: os-useridentity\'s rows by uuid, its lifetime in seconds: %r' % (rows,))
    check(not policies.read(root_of(config_text(on='0')))['on'] and not policies.read(root_of(config_text(enabled='0')))['on']
          and not policies.read(None)['on'], 'read: off with the switch off, Block Lists off, or no config.xml')
    weird = config_text(rows={'not-a-uuid': ('1', 'x', G_STAFF, 'gambling'),
                              P_STAFF: ('1', 'Staff &lt;b&gt;', G_STAFF + ',nope,../x', 'gambling,../x,games')})
    got = policies.read(root_of(weird))['rows']
    check(len(got) == 1 and got[0]['users'] == [G_STAFF] and got[0]['categories'] == ['gambling', 'games']
          and '<' not in got[0]['description'],
          'read: a row without a uuid left out; a user that is no uuid, a category that is no id left out: %r' % (got,))

    entries, groups, error, note = policies.identity_files()
    own = policies.own_addresses(root)
    resolved = policies.resolve(conf, entries, groups, now, own)
    held = resolved['addresses']
    check(sorted(held) == ['192.0.2.10', '192.0.2.14', '192.0.2.16', '192.0.2.30', '2001:db8::10'] and error is None
          and note is None,
          'resolve: Staff\'s users (by the directory\'s groups) and grace (a user row), IPv4 and IPv6: %r' % (sorted(held),))
    check(held['192.0.2.10'] == {'user': 'alice', 'policies': [P_STAFF], 'categories': ['gambling'], 'first': now - 300}
          and held['192.0.2.14']['policies'] == [P_GRACE] and held['192.0.2.14']['categories'] == ['games'],
          'resolve: each address with its user, its policies and their categories - a policy switched off not among them')
    check('192.0.2.11' not in held and '192.0.2.15' not in held,
          'resolve: bob in no group of a policy, heidi in Sales, a row switched off in User Identity - not held')
    check(resolved['left_out'] == {'shared': 1, 'expired': 1, 'own': 1, 'not an address': 1},
          'resolve: an address shared by two users within the lifetime, a mapping past its expiry, the firewall\'s own '
          'address, a key that is no address - left out: %r' % (resolved['left_out'],))
    check(resolved['per_policy'] == {P_STAFF: 4, P_GRACE: 1, P_SALES: 0},
          'resolve: each enabled policy\'s count: %r' % (resolved['per_policy'],))
    check(policies.resolve(conf, entries, groups, now, None)['addresses'] == {},
          'resolve: the firewall\'s addresses not read - no one held')
    for label, text in (('the switch off', config_text(on='0')), ('Block Lists off', config_text(enabled='0')),
                        ('User Identity off', config_text(ui='0'))):
        c = policies.read(root_of(text))
        check(policies.resolve(c, entries, groups, now, own)['addresses'] == {}, 'resolve: %s - no one held' % label)
    policies.IDENTITY_SCRIPTS = os.path.join(tmp, 'nowhere')
    c = policies.read(root)
    check(policies.resolve(c, entries, groups, now, own)['addresses'] == {}
          and policies.english(policies.problem(c)) == 'User Identity (os-useridentity) is not installed: no policy holds anyone',
          'resolve: os-useridentity not installed - no one held, and said')
    policies.IDENTITY_SCRIPTS = os.path.join(tmp, 'scripts-useridentity')

    # os-useridentity's files: missing, broken, of another form
    write(policies.MAP, '{broken')
    check(policies.identity_files()[2]['text'] == 'the map of User Identity could not be read', 'identity_files: a broken map said')
    write(policies.MAP, json.dumps({'version': 2, 'map': {}}))
    check(policies.identity_files()[2]['text'] == 'the map of User Identity is of a form not known here',
          'identity_files: a map of a version not known here - not read, said')
    os.unlink(policies.MAP)
    check(policies.identity_files() == ({}, groups, None, None), 'identity_files: no map yet - no one mapped, no error')
    write(policies.MAP, json.dumps(identity_map(now)))
    write(policies.GROUPS, '[1')
    e, g, err, note = policies.identity_files()
    check(e and g == {} and err is None and note['text'] == 'the groups of User Identity could not be read: no group row holds anyone',
          'identity_files: groups unreadable - the map kept, the groups none, said apart from an error: %r' % ((err, note),))
    # as the page and categories.py take it, through now_of(): the user row holds its user all the same
    got, why = policies.now_of(conf, root, now)
    check(sorted(got['addresses']) == ['192.0.2.14'] and why == note,
          'now_of: groups unreadable - grace (a user row) still held, no group row\'s user, and the line says why: %r %r'
          % (sorted(got['addresses']), why))
    write(policies.GROUPS, json.dumps(GROUPS))
    got, why = policies.now_of(conf, root, now)
    check(sorted(got['addresses']) == sorted(held) and why is None, 'now_of: the groups read again - everyone held, nothing said')

    # what the firewall depends on, each of which may stand for many clients: never held, whoever User
    # Identity maps to it - a gateway (grace's address), a dynamic gateway (ivan's), resolv.conf's DNS server
    # (frank's), a forwarding server of Unbound (alice's IPv6 address)
    write(os.path.join(os.path.dirname(ids_list.ROUTERS[0]), 'igb0_router'), '192.0.2.16\n')
    write(ids_list.RESOLV, 'search example\nnameserver 127.0.0.1\nnameserver 192.0.2.30\n')
    # - a VPN connection's remote addresses written as any (0.0.0.0/0, ::/0) are no one host: not taken
    deps = root_of(config_text(extra='<gateways><gateway_item><gateway>192.0.2.14</gateway></gateway_item></gateways>'
                                     '<Swanctl><Connections><Connection><remote_addrs>0.0.0.0/0,::/0</remote_addrs>'
                                     '</Connection></Connections></Swanctl>',
                               unbound='<dots><dot><type>forward</type><domain>example</domain><server>2001:db8::10</server></dot></dots>'))
    got, why = policies.now_of(policies.read(deps), deps, now)
    check(sorted(got['addresses']) == ['192.0.2.10'] and got['left_out'].get('depends') == 4 and why is None,
          'now_of: a gateway, a dynamic gateway, a DNS server and a forwarding server of Unbound - never held, as an '
          'address that may stand for many clients; a VPN peer of any address not one: %r %r' % (sorted(got['addresses']), got['left_out']))
    os.unlink(os.path.join(os.path.dirname(ids_list.ROUTERS[0]), 'igb0_router'))
    os.unlink(ids_list.RESOLV)
    got, why = policies.now_of(conf, root, now)
    check(sorted(got['addresses']) == sorted(held) and 'depends' not in got['left_out'],
          'now_of: none of them any more - everyone held again')

    # what Unbound is given: an archive each, the addresses each family apart, single addresses
    entries_ = categories.catalogue()
    users, over = policies.unbound_users(resolved, entries_, set(), {'gambling', 'games'})
    check(users == {'gambling': {'categories': ['gambling'], 'nets': {'4': ['192.0.2.10/32', '192.0.2.16/32', '192.0.2.30/32'],
                                                                      '6': ['2001:db8::10/128']}},
                    'games': {'categories': ['games'], 'nets': {'4': ['192.0.2.14/32']}}} and over == 0,
          'unbound_users: an archive each, IPv4 and IPv6 apart, each address /32 or /128: %r' % (users,))
    check(list(policies.unbound_users(resolved, entries_, {'gambling'}, {'gambling', 'games'})[0]) == ['games'],
          'unbound_users: an archive blocked for every client already left out')
    check(list(policies.unbound_users(resolved, entries_, set(), {'games'})[0]) == ['games'],
          'unbound_users: an archive not fetched yet left out')
    # Unbound's module tries a policy's addresses one by one at each query of its names: NETS at most, the rest
    # held by the cut by server name alone and counted for the tab
    saved_nets, policies.NETS = policies.NETS, 2
    users, over = policies.unbound_users(resolved, entries_, set(), {'gambling', 'games'})
    check(users['gambling']['nets']['4'] == ['192.0.2.10/32', '192.0.2.16/32'] and users['gambling']['nets']['6'] == ['2001:db8::10/128']
          and over == 1, 'unbound_users: at most NETS addresses a policy, the lowest kept, the one left out counted: %r %r' % (users, over))
    policies.NETS = saved_nets
    check(policies.NETS == 2048, 'NETS: a few thousand addresses a policy at most (Unbound\'s scan of them at each query)')

    # the TLS log: what the Intrusion Detection must log for the server name
    for label, args, want in (
            ('off', {'ids': '0'}, 'the Intrusion Detection is off'),
            ('no TLS log', {'tls': '0'}, 'does not log TLS'),
            ('neither extended nor sni', {'extended': '0'}, 'has no server name'),
            ('custom fields without sni', {'custom': 'subject,ja4'}, 'has no server name'),
            ('custom fields with sni, extended off', {'custom': 'ja4,sni', 'extended': '0'}, None),
            ('extended', {}, None)):
        got = policies.sni_problem(root_of(config_text(**args)))
        check((got is None) if want is None else (got is not None and want in got['text']),
              'sni_problem: %s - %r' % (label, got))
    text = policies.sni_problem(root_of(config_text(extended='0')))['text']
    check(text.index('add sni to Eve TLS custom logging') < text.index('Eve TLS extended logging'),
          'sni_problem: sni in custom logging said first - extended logging writes the certificates too: %r' % (text,))

    # where the Intrusion Detection listens: on interfaces that lead to a gateway alone, it sees the users'
    # IPv4 connections after NAT, from the firewall's own address - said, OPNsense's default (WAN) first
    for label, args, want in (
            ('LAN', {'listen': 'lan'}, False),
            ('WAN alone, as OPNsense sets it by default', {'listen': 'wan'}, True),
            ('an interface with a gateway set', {'listen': 'opt1'}, True),
            ('WAN and a second WAN', {'listen': 'wan,opt1'}, True),
            ('LAN and WAN', {'listen': 'lan,wan'}, False),
            ('WAN alone, outbound NAT off', {'listen': 'wan', 'extra': '<nat><outbound><mode>disabled</mode></outbound></nat>'}, False),
            ('WAN alone, outbound NAT hybrid', {'listen': 'wan', 'extra': '<nat><outbound><mode>hybrid</mode></outbound></nat>'}, True),
            ('WAN alone, the Intrusion Detection off', {'listen': 'wan', 'ids': '0'}, False),
            ('an interface name that is no name', {'listen': '../lan'}, False)):
        got = policies.nat_problem(root_of(config_text(**args)))
        check((got is not None and 'after NAT' in got['text']) == want, 'nat_problem: %s - %r' % (label, got))
    wan = policies.page(root_of(config_text(listen='wan')))
    check(wan['sni']['problem'] is not None and 'after NAT' in wan['sni']['problem']['text'],
          'page: the Intrusion Detection on WAN alone - said where the cut by server name is: %r' % (wan['sni'],))

    # the DNS part and the domain controllers: domain members that ask them reach Unbound from their address,
    # which User Identity never maps - said where Unbound sends nothing to any domain controller of User Identity
    dc = '<domain_controllers>192.0.2.250,192.0.2.251</domain_controllers>'

    def dot(server, enabled='1', kind='forward'):
        return '<dot><enabled>%s</enabled><type>%s</type><domain>example</domain><server>%s</server></dot>' % (enabled, kind, server)
    for label, args, want in (
            ('no domain controller named in User Identity', {}, False),
            ('domain controllers, no Query Forwarding', {'identity': dc}, True),
            ('the domain forwarded to one of them', {'identity': dc, 'unbound': '<dots>' + dot('192.0.2.251') + '</dots>'}, False),
            ('forwarded to one of them written as a network of one address', {'identity': dc, 'unbound': '<dots>' + dot('192.0.2.250/32') + '</dots>'}, False),
            ('forwarded to one of them, the entry switched off', {'identity': dc, 'unbound': '<dots>' + dot('192.0.2.250', '0') + '</dots>'}, True),
            ('forwarded to another server', {'identity': dc, 'unbound': '<dots>' + dot('198.51.100.53') + '</dots>'}, True),
            ('Use System Nameservers, a domain controller among them', {'identity': dc, 'unbound': '<forwarding><enabled>1</enabled></forwarding>',
                                                                       'extra': '<system><dnsserver>192.0.2.250</dnsserver></system>'}, False),
            ('a domain controller among the system nameservers, Use System Nameservers off', {
                'identity': dc, 'extra': '<system><dnsserver>192.0.2.250</dnsserver></system>'}, True)):
        got = policies.dns_problem(root_of(config_text(**args)))
        check((got is not None and 'domain controllers' in got['text']) == want, 'dns_problem: %s - %r' % (label, got))
    check(policies.page(root_of(config_text(identity=dc)))['dns']['problem'] is not None
          and policies.page(root_of(config_text(identity=dc, on='0')))['dns']['problem'] is None
          and policies.page(root)['dns']['problem'] is None,
          'page: the DNS part\'s warning while the policies are on, and only where Unbound sends nothing to a domain controller')

    # the page: counts, never a user's name or an address
    page = policies.page(root)
    text = json.dumps(page)
    check(page['on'] and page['addresses'] == 5 and page['problem'] is None and page['identity']['groups'] == 2
          and page['identity']['users'] == 1 and page['sni']['problem'] is None,
          'page: on, five addresses held, User Identity\'s rows counted: %r' % (page,))
    check(not any(word in text for word in ('alice', 'grace', '192.0.2.10', 'Staff')),
          'page: no user\'s name, no address, no row\'s name in what the page is given')
    out = io.StringIO()
    with redirect_stdout(out):
        categories.CONFIG = os.path.join(tmp, 'config.xml')
        write(categories.CONFIG, config_text())
        policies.main([])
    answer = json.loads(out.getvalue())
    check(answer['on'] and answer['policies'][P_STAFF] == {'addresses': 4, 'cut': 0} and answer['policies'][P_OFF]['addresses'] == 0
          and not any(word in out.getvalue() for word in ('alice', '192.0.2')),
          'policies.py: each policy\'s addresses now and its cuts, counts only: %r' % (answer,))


def handler_tests(tmp):
    """The handler's policies of the users, through the stand-in of OPNsense's blocklists.py and a matcher
    that knows the client's address."""
    handler = tc.load_handler(os.path.join(tmp, 'core'))
    handler.ACTIVE = os.path.join(tmp, 'unbound.json')
    handler.DATA = tmp
    write(os.path.join(tmp, 'gambling.domains'), 'casino.example\nbet.example\ncasino.example\nsafe.casino.example\n')
    write(os.path.join(tmp, 'games.domains'), 'play.example\n')
    write(os.path.join(tmp, 'adult.domains'), 'adult.example\n')
    users = {'gambling': {'categories': ['gambling'], 'nets': {'4': ['192.0.2.10/32', '192.0.2.16/32'], '6': ['2001:db8::10/128']}},
             'games': {'categories': ['games'], 'nets': {'4': ['192.0.2.14/32']}}}
    write(handler.ACTIVE, json.dumps({'categories': {}, 'exceptions': ['safe.casino.example'], 'files': {}, 'users': users}))
    h = handler.UT1BlocklistHandler()
    merged = tc.merge([h])
    ids = [p['id'] for p in h.get_policies()]
    v4, v6, games = handler.users_policy('gambling', '4'), handler.users_policy('gambling', '6'), handler.users_policy('games', '4')
    check(ids == [v4, v6, games] and len(set(ids)) == 3 and all(i.startswith(handler.POLICY_PREFIX) for i in ids)
          and handler.POLICY not in ids,
          'handler: users only - no policy for every client, one for each archive and family, ids on the prefix: %r' % (ids,))
    check(all(p.get('stamp') == h.stamp and h.stamp for p in h.get_policies()), 'handler: every policy stamped')
    check([p['description'] for p in h.get_policies()] == ['Block Lists: web policies by user, gambling (IPv4)',
                                                           'Block Lists: web policies by user, gambling (IPv6)',
                                                           'Block Lists: web policies by user, games (IPv4)'],
          'handler: each described by its categories and family')
    # the first test, by DNS: the first user blocked from a category, the second let through
    check(decide(merged, 'www.casino.example', '192.0.2.10') == v4 and decide(merged, 'casino.example', '192.0.2.16') == v4,
          'DNS: a user of the policy blocked from its category, a name and a name under it')
    check(decide(merged, 'www.casino.example', '192.0.2.11') is False and decide(merged, 'casino.example', '198.51.100.7') is False,
          'DNS: a user no policy holds, and any other client, let through')
    # the same user's question passed on by the domain controller it asks (192.0.2.250): Unbound sees the
    # domain controller's address, which no policy holds - why the tab says so (policies.dns_problem())
    check(decide(merged, 'www.casino.example', '192.0.2.250') is False,
          'DNS: a held user\'s question forwarded by its domain controller reaches Unbound from the domain controller - not held')
    check(decide(merged, 'casino.example', '2001:db8::10') == v6 and decide(merged, 'casino.example', '2001:db8::11') is False,
          'DNS: the same user by its IPv6 address, by the IPv6 policy; another IPv6 address let through')
    check(decide(merged, 'play.example', '192.0.2.14') == games and decide(merged, 'play.example', '192.0.2.10') is False,
          'DNS: each user only the categories of its own policies')
    check(decide(merged, 'safe.casino.example', '192.0.2.10') is False and decide(merged, 'www.safe.casino.example', '192.0.2.10') is False
          and decide(merged, 'safe.casino.example.evil.example', '192.0.2.10') is False,
          'DNS: an exception lets its name and every name under it through for the users too')
    check(len(merged['data']['casino.example']) == 2 and 'safe.casino.example' not in merged['data'],
          'DNS: a name held once for each policy of its users, though its file has it twice; an excepted name not given')

    # beside the policy for every client and an owner's policy for the user's network
    base = sys.modules['blocklists'].BaseBlocklistHandler

    class OwnerHandler(base):
        """A policy of the owner's in Unbound DNS: Blocklists, for 192.0.2.0/24, holding casino.example
        and letting it through by its allowlist - and play.example, blocked for that network."""

        def __init__(self):
            self.priority = 10
            self.config = None

        def get_policies(self):
            return [{'id': 'owner-policy', 'source_nets': ['192.0.2.0/24'], 'address': '0.0.0.0', 'rcode': 'NOERROR',
                     'description': 'Office', 'passlist': r'(.*\.)?casino\.example$'}]

        def blocklists_iter(self):
            yield 'casino.example', 'owner-policy', {'bl': 'custom1', 'wildcard': True}
            yield 'play.example', 'owner-policy', {'bl': 'custom1', 'wildcard': True}

    write(handler.ACTIVE, json.dumps({'categories': {'gambling': 'gambling'}, 'exceptions': [], 'files': {}, 'users': {
        'games': users['games']}}))
    h = handler.UT1BlocklistHandler()
    merged = tc.merge([OwnerHandler(), h])
    check(decide(merged, 'casino.example', '192.0.2.11') is False and decide(merged, 'casino.example', '198.51.100.7') == handler.POLICY,
          'beside an owner\'s policy: his allowlist lets his network through, the policy for every client blocks the rest')
    check(decide(merged, 'play.example', '192.0.2.14') == games and decide(merged, 'play.example', '192.0.2.20') == 'owner-policy',
          'beside an owner\'s policy: a user\'s single address decided by the user\'s policy first, the most specific')
    write(handler.ACTIVE, json.dumps({'categories': {}, 'exceptions': [], 'files': {}, 'users': {'gambling': users['gambling']}}))
    merged = tc.merge([OwnerHandler(), handler.UT1BlocklistHandler()])
    check(decide(merged, 'casino.example', '192.0.2.10') == v4 and decide(merged, 'casino.example', '192.0.2.11') is False,
          'an owner\'s allowlist for the network does not let a user\'s policy\'s name through for that user - '
          'the exceptions of the plugin do; the network\'s other clients let through')

    class ExactOwnerHandler(OwnerHandler):
        """The owner's policy for 192.0.2.0/24 holding www.casino.example as it is - no wildcard - and
        letting it through by its allowlist."""

        def get_policies(self):
            return [dict(OwnerHandler.get_policies(self)[0], passlist=r'(.*\.)?www\.casino\.example$')]

        def blocklists_iter(self):
            yield 'www.casino.example', 'owner-policy', {'bl': 'custom1', 'wildcard': False}

    merged = tc.merge([ExactOwnerHandler(), handler.UT1BlocklistHandler()])
    check(decide(merged, 'www.casino.example', '192.0.2.10') is False and decide(merged, 'm.casino.example', '192.0.2.10') == v4,
          'except where the owner\'s policy holds the exact name asked for: Unbound decides that name before any '
          'name above it, so his allowlist lets it through for the user too; a name beside it stays blocked')

    # what is not one address of its family is never given: OPNsense's blocklists.py would stop at it
    handler.logged.clear()
    write(handler.ACTIVE, json.dumps({'categories': {}, 'exceptions': [], 'files': {}, 'users': {
        'gambling': {'categories': ['gambling'], 'nets': {
            '4': ['192.0.2.10/32', '192.0.2.10/24', '192.0.2.0/31', '192.0.2.11', '2001:db8::10/128', 'x', 7, '192.0.2.10/32'],
            '6': ['2001:db8::10/128', '2001:0db8::11/128', '2001:db8::/64', '192.0.2.12/32']}},
        'adult': {'categories': ['adult'], 'nets': {'4': ['192.0.2.10/32']}},
        'games': {'categories': ['adult', 'games'], 'nets': {'4': ['192.0.2.14/32']}},
        '../x': {'categories': ['gambling'], 'nets': {'4': ['192.0.2.10/32']}},
        'nogood': {'categories': ['gambling'], 'nets': {'4': ['192.0.2.0/24']}}}}))
    h = handler.UT1BlocklistHandler()
    given = {p['id']: p['source_nets'] for p in h.get_policies()}
    check(given == {v4: ['192.0.2.10/32'], v6: ['2001:db8::10/128']},
          'handler: host bits, two addresses, no length, the other family, a word, an address written long - left out; '
          'adult, an archive naming it, a name that climbs out, an archive with no good address - no policy: %r' % (given,))
    check(any('not one address of IPv4' in m for m in handler.logged) and any('cannot be chosen' in m for m in handler.logged),
          'handler: what is left out said in Unbound\'s log')
    tc.merge([h])       # OPNsense's own parse of each network (ip_network, strict) raises on none of them
    check(handler.NETS == policies.NETS, 'handler: the same cap of addresses a policy as categories.py gives (policies.NETS)')
    saved_nets, handler.NETS = handler.NETS, 1
    write(handler.ACTIVE, json.dumps({'categories': {}, 'exceptions': [], 'files': {}, 'users': {'gambling': users['gambling']}}))
    check(handler.UT1BlocklistHandler().get_policies()[0]['source_nets'] == ['192.0.2.10/32'], 'handler: at most NETS addresses a policy')
    handler.NETS = saved_nets


def run_tests(tmp):
    """categories.py giving Unbound the policies' users: their categories fetched, ACTIVE's users, a rebuild
    only when they change, taken out when the policies are off - through the stand-in of blocklists.py."""
    state = os.path.join(tmp, 'state')
    os.makedirs(state)
    categories.STATE_DIR = state
    categories.STATUS = os.path.join(state, 'status.json')
    categories.ACTIVE = os.path.join(state, 'unbound.json')
    categories.CATALOGUE = os.path.join(state, 'catalogue.json')
    categories.LOCK = os.path.join(state, 'lock')
    categories.MARKER = os.path.join(state, 'rebuild')
    categories.CONFIG = os.path.join(tmp, 'config.xml')
    categories.DNSBL = os.path.join(tmp, 'dnsbl.json')
    categories.CORE_LOCK = os.path.join(tmp, 'core.lock')
    server = tc.Server()
    categories.URLOPEN = server
    categories.say = lambda message: None
    stamp = 'Wed, 18 Nov 2026 21:50:17 GMT'
    server.put('gambling.tar.gz', tc.tar([('gambling/domains', GAMBLING)]), stamp)
    server.put('games.tar.gz', tc.tar([('games/domains', GAMES)]), stamp)
    server.put('phishing.tar.gz', tc.tar([('phishing/domains', b'phish.example\n')]), stamp)
    server.put('global_usage', tc.GLOBAL_USAGE.encode(), stamp)
    handler = tc.load_handler(os.path.join(tmp, 'core'))
    handler.ACTIVE, handler.DATA = categories.ACTIVE, state
    categories.HANDLER = handler.__file__
    reloads = []

    def configctl(*args):
        reloads.append(json.load(open(categories.ACTIVE)))
        merged = tc.merge([handler.UT1BlocklistHandler()])
        with open(categories.DNSBL, 'w') as fh:
            if merged['data']:
                json.dump(merged, fh, separators=(',', ':'))
        return types.SimpleNamespace(returncode=0, stdout='OK\n', stderr='')
    categories.configctl = configctl
    categories.core_busy = lambda: False
    now = int(time.time())
    identity(tmp, now)
    ids_list.ifconfig_text = lambda: IFCONFIG

    def merged():
        return json.load(open(categories.DNSBL)) if os.path.getsize(categories.DNSBL) else {'data': {}, 'config': {}}

    write(categories.CONFIG, config_text(on='0'))
    out = categories.run(now=now, apply=True)
    check(server.requests == [] and not os.path.exists(categories.ACTIVE) and reloads == [],
          'run: policies off and no category chosen - no one contacted, nothing written')

    write(categories.CONFIG, config_text())
    out = categories.run(now=now, apply=True)
    active = json.load(open(categories.ACTIVE))
    check(server.asked('gambling.tar.gz') and server.asked('games.tar.gz') and not server.asked('phishing.tar.gz'),
          'run: the categories of the enabled policies fetched; one of a policy switched off not')
    check(active['categories'] == {} and active.get('users') == {
        'gambling': {'categories': ['gambling'], 'nets': {'4': ['192.0.2.10/32', '192.0.2.16/32', '192.0.2.30/32'],
                                                          '6': ['2001:db8::10/128']}},
        'games': {'categories': ['games'], 'nets': {'4': ['192.0.2.14/32']}}}
          and active['exceptions'] == ['safe.casino.example'] and set(active['files']) == {'gambling', 'games'},
          'run: ACTIVE - no category for every client, the users of each archive, the exceptions: %r' % (active,))
    check(len(reloads) == 1 and out['users'] == 5 and categories.written(categories.expected()),
          'run: one rebuild, and Unbound\'s data holds every policy of the users with this stamp')
    data = merged()
    v4 = handler.users_policy('gambling', '4')
    check(decide(data, 'www.casino.example', '192.0.2.10') == v4 and decide(data, 'www.casino.example', '192.0.2.11') is False,
          'the first test by DNS, through the run: alice blocked from Gambling, bob let through')
    status = json.load(open(categories.STATUS))
    check(status['policies']['addresses'] == 5 and status['policies']['archives'] == ['gambling', 'games']
          and status['policies']['categories'] == ['gambling', 'games'],
          'run: what the page says of the policies\' DNS part: %r' % (status['policies'],))
    page = categories.page(categories.settings())
    rows = {r['id']: r for r in page['rows']}
    check(rows['games']['policy'] and not rows['games']['chosen'] and rows['games']['state']
          and not rows['phishing']['policy'] and page['users']['addresses'] == 5 and page['users']['entries'] == 2 * 2 + 1
          and page['users']['memory'] == 5 * page['bytes_per_name'] and page['users']['changed'],
          'page: a category of a policy alone marked so, with its state; the users\' entries and their memory, an estimate')

    # nothing changed: no rebuild; the same run writes nothing
    before = os.stat(categories.STATUS).st_mtime_ns
    categories.run(now=now + 300)
    check(len(reloads) == 1 and os.stat(categories.STATUS).st_mtime_ns == before,
          'run: five minutes on, the same users - no rebuild, nothing written')
    # a user mapped since: one rebuild with the address
    data_ = identity_map(now)
    data_['map']['192.0.2.17'] = entry('alice', now)
    write(policies.MAP, json.dumps(data_))
    categories.run(now=now + 600)
    check(len(reloads) == 2 and '192.0.2.17/32' in json.load(open(categories.ACTIVE))['users']['gambling']['nets']['4']
          and decide(merged(), 'casino.example', '192.0.2.17') == v4,
          'run: alice on a third device - one rebuild, the address given')
    # the rebuild did not happen (blocklists.py left at once): owed, and the stamp tells
    write(policies.MAP, json.dumps(identity_map(now)))
    real = categories.configctl
    categories.configctl = lambda *args: types.SimpleNamespace(returncode=0, stdout='OK\n', stderr='')
    categories.RELOAD_TIMEOUT = 0
    categories.run(now=now + 900)
    check(json.load(open(categories.STATUS))['reload']['pending'] and not categories.written(categories.expected()),
          'run: a rebuild that wrote nothing - every policy of the users still has the old stamp: owed')
    categories.configctl = real
    categories.run(now=now + 1200)
    check(not json.load(open(categories.STATUS))['reload']['pending'] and categories.written(categories.expected())
          and len(reloads) == 3, 'run: the next run rebuilds it')

    # over the cap: the lowest addresses given to Unbound, the rest counted for the tab - the cut by server
    # name alone holds them
    saved_nets, policies.NETS = policies.NETS, 2
    categories.run(now=now + 1350)
    status, page = json.load(open(categories.STATUS)), categories.page(categories.settings())
    check(status['policies']['over'] == 1 and status['policies']['cap'] == 2 and page['users']['over'] == 1
          and page['users']['cap'] == 2
          and json.load(open(categories.ACTIVE))['users']['gambling']['nets']['4'] == ['192.0.2.10/32', '192.0.2.16/32'],
          'run: over the cap - the lowest addresses given to Unbound, the one left out counted for the tab: %r' % (status['policies'],))
    policies.NETS = saved_nets
    categories.run(now=now + 1400)
    check(json.load(open(categories.STATUS))['policies']['over'] == 0 and categories.page(categories.settings())['users']['over'] == 0,
          'run: under the cap again - nothing left out, nothing said')

    # a category for every client too: no policy of the users for it
    write(categories.CONFIG, config_text(general='gambling'))
    categories.run(now=now + 1500, apply=True)
    active = json.load(open(categories.ACTIVE))
    check(active['categories'] == {'gambling': 'gambling'} and list(active.get('users') or {}) == ['games']
          and decide(merged(), 'casino.example', '192.0.2.11') == handler.POLICY,
          'run: Gambling for every client - its users\' policy left out, every client blocked by the one: %r' % (active,))
    # the policies off: their users out of Unbound, a category of theirs alone deleted
    write(categories.CONFIG, config_text(on='0', general='gambling'))
    categories.run(now=now + 1800)
    active = json.load(open(categories.ACTIVE))
    data = merged()
    check('users' not in active and not os.path.exists(os.path.join(state, 'games.domains'))
          and os.path.exists(os.path.join(state, 'gambling.domains'))
          and not any(pid != handler.POLICY for pid in categories.ours(data['config'])),
          'run: the policies off - their users out of ACTIVE and Unbound, the category of theirs alone deleted')
    # switched off by the self-check: the users' addresses go on into ACTIVE, and Unbound is asked for nothing -
    # what it is given when they are switched on again is who holds an address then
    write(categories.CONFIG, config_text())
    categories.run(now=now + 1900, apply=True)
    asked = len(reloads)
    data_ = identity_map(now)
    data_['map']['192.0.2.17'] = entry('alice', now)
    del data_['map']['192.0.2.10']
    write(policies.MAP, json.dumps(data_))
    categories.run(now=now + 2000, off=True)
    held = json.load(open(categories.ACTIVE))['users']['gambling']['nets']['4']
    check(len(reloads) == asked and '192.0.2.17/32' in held and '192.0.2.10/32' not in held,
          'run, switched off by the self-check: the address alice left no longer in ACTIVE, the new one in it, no rebuild: %r' % (held,))
    # Block Lists off: nothing of the plugin's left in Unbound
    write(categories.CONFIG, config_text(enabled='0', general='gambling'))
    categories.run(now=now + 2100)
    check(not categories.ours(merged()['config']) and categories.written(None),
          'run: Block Lists off - no policy of the plugin\'s in Unbound')


def tls(src, sport, dst, dport, name, at, proto='TCP'):
    """A TLS line as Suricata writes it to eve.json, with its server name."""
    line = {'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(int(at))) + '.%06d+0000' % int((at % 1) * 1e6),
            'flow_id': 1, 'in_iface': 'igb1', 'event_type': 'tls', 'src_ip': src, 'src_port': sport, 'dest_ip': dst,
            'dest_port': dport, 'proto': proto,
            'tls': {'sni': name, 'version': 'TLS 1.3', 'ja4': 't13d1516h2_8daaf6152771_02713d6af862'}}
    return json.dumps(line, separators=(',', ':')) + '\n'


# pf's states as `pfctl -ss -vv` writes them, made now: alice's connection to a casino, both halves (the LAN
# side, and the WAN side translated); bob's; grace's; alice's over IPv6; frank's, and frank's to the
# firewall's web GUI (443), which is never cut; alice's to the firewall's own address; and one for each
# connection that must not be cut, so a wrong cut shows: carol's (shared), alice's to a game (not her
# category), to a name an exception covers, and one made ten minutes ago, before her mapping's line
STATES = '''all tcp 203.0.113.80:443 <- 192.0.2.10:50001       ESTABLISHED:ESTABLISHED
   age 00:00:00, expires in 24:00:00, 5:4 pkts, 600:900 bytes, rule 5
   id: 00000000000000b1 creatorid: 12345678
all tcp 198.51.100.2:61001 (192.0.2.10:50001) -> 203.0.113.80:443       ESTABLISHED:ESTABLISHED
   age 00:00:00, expires in 24:00:00, 5:4 pkts, 600:900 bytes, rule 7
   id: 00000000000000b2 creatorid: 12345678
all tcp 203.0.113.80:443 <- 192.0.2.11:50002       ESTABLISHED:ESTABLISHED
   age 00:00:00, expires in 24:00:00, 5:4 pkts, 600:900 bytes, rule 5
   id: 00000000000000b3 creatorid: 12345678
all tcp 203.0.113.81:443 <- 192.0.2.14:50003       ESTABLISHED:ESTABLISHED
   age 00:00:00, expires in 24:00:00, 5:4 pkts, 600:900 bytes, rule 5
   id: 00000000000000b4 creatorid: 12345678
all tcp 2001:db8:5::80[443] <- 2001:db8::10[50004]       ESTABLISHED:ESTABLISHED
   age 00:00:00, expires in 24:00:00, 5:4 pkts, 600:900 bytes, rule 5
   id: 00000000000000b5 creatorid: 12345678
all tcp 203.0.113.80:443 <- 192.0.2.30:50005       ESTABLISHED:ESTABLISHED
   age 00:00:00, expires in 24:00:00, 5:4 pkts, 600:900 bytes, rule 5
   id: 00000000000000b6 creatorid: 12345678
all tcp 192.0.2.1:443 <- 192.0.2.30:50100       ESTABLISHED:ESTABLISHED
   age 00:00:00, expires in 24:00:00, 5:4 pkts, 600:900 bytes, rule 5
   id: 00000000000000b7 creatorid: 12345678
all tcp 192.0.2.1:8443 <- 192.0.2.10:50006       ESTABLISHED:ESTABLISHED
   age 00:00:00, expires in 24:00:00, 5:4 pkts, 600:900 bytes, rule 5
   id: 00000000000000b8 creatorid: 12345678
all tcp 203.0.113.80:443 <- 192.0.2.10:50007       ESTABLISHED:ESTABLISHED
   age 00:00:00, expires in 24:00:00, 5:4 pkts, 600:900 bytes, rule 5
   id: 00000000000000b9 creatorid: 12345678
all tcp 203.0.113.80:443 <- 192.0.2.12:50010       ESTABLISHED:ESTABLISHED
   age 00:00:00, expires in 24:00:00, 5:4 pkts, 600:900 bytes, rule 5
   id: 00000000000000c1 creatorid: 12345678
all tcp 203.0.113.82:443 <- 192.0.2.10:50011       ESTABLISHED:ESTABLISHED
   age 00:00:00, expires in 24:00:00, 5:4 pkts, 600:900 bytes, rule 5
   id: 00000000000000c2 creatorid: 12345678
all tcp 203.0.113.83:443 <- 192.0.2.10:50012       ESTABLISHED:ESTABLISHED
   age 00:00:00, expires in 24:00:00, 5:4 pkts, 600:900 bytes, rule 5
   id: 00000000000000c3 creatorid: 12345678
all tcp 203.0.113.85:443 <- 192.0.2.10:50014       ESTABLISHED:ESTABLISHED
   age 00:10:05, expires in 24:00:00, 5:4 pkts, 600:900 bytes, rule 5
   id: 00000000000000c4 creatorid: 12345678
'''


def sni_tests(tmp):
    now = int(time.time())
    state = os.path.join(tmp, 'sni')
    sni_cut.CONFIG = categories.CONFIG = os.path.join(tmp, 'config.xml')
    sni_cut.EVE = os.path.join(tmp, 'eve.json')
    sni_cut.STATE_DIR = state
    sni_cut.STATUS = os.path.join(state, 'status.json')
    sni_cut.LOCK = os.path.join(state, 'lock')
    policies.SNI_STATUS = sni_cut.STATUS
    data_dir = os.path.join(tmp, 'categories')
    os.makedirs(data_dir)
    categories.STATE_DIR = data_dir
    categories.CATALOGUE = os.path.join(data_dir, 'catalogue.json')
    write(os.path.join(data_dir, 'gambling.domains'), GAMBLING.decode())
    write(os.path.join(data_dir, 'games.domains'), GAMES.decode())
    identity(tmp, now)
    ids_list.ifconfig_text = lambda: IFCONFIG
    killed, said, hw = [], [], []
    run = subprocess.run
    for rc, want in ((0, 'states'), (1, None)):
        subprocess.run = lambda *a, rc=rc, **kw: types.SimpleNamespace(returncode=rc, stdout='states')
        check(sni_cut.pf_states() == want, "sni_cut.py: pf's states read, and none where pfctl ends with %d" % rc)
    subprocess.run = run
    sni_cut.pf_states = lambda: STATES
    sni_cut.kill = lambda sid: killed.append(sid) or True
    sni_cut.log = said.append
    fake = types.ModuleType('xgs_hwdrop')
    # each call with the states killed so far: the hardware step comes before the reading's first kill
    fake.drop_ends = lambda groups: hw.append((len(killed), sorted((p, sorted(e)) for p, e in groups))) or len(hw[-1][1])
    ja4_cut._hwdrop[ja4_cut.HWDROP] = fake

    def log(*lines):
        with open(sni_cut.EVE, 'a', newline='\n') as fh:
            fh.write(''.join(lines))

    def config(**args):
        write(sni_cut.CONFIG, config_text(**args))
        config.n = getattr(config, 'n', 0) + 1
        os.utime(sni_cut.CONFIG, (now + config.n, now + config.n))

    def quiet_main(*argv):
        out = io.StringIO()
        with redirect_stdout(out):
            sni_cut.main(list(argv))
        return json.loads(out.getvalue())

    # never turned on: nothing made
    config(on='0')
    log(tls('192.0.2.10', 50001, '203.0.113.80', 443, 'www.casino.example', now))
    answer = quiet_main()
    check(not os.path.exists(state) and 'off' in answer['message'], 'sni: off and never on - no folder made: %r' % (answer,))

    # turned on: the log from its end, what was logged before not cut
    config()
    os.makedirs(state)
    w = sni_cut.Watch()
    w.once(now=now)
    check(w.state['since'] == now and w.state['offset'] == os.path.getsize(sni_cut.EVE) and killed == [],
          'sni: turned on - the log taken from its end, the line before it not cut')

    t = time.time()
    log(tls('192.0.2.10', 50001, '203.0.113.80', 443, 'www.casino.example', t),       # alice: cut
        tls('192.0.2.11', 50002, '203.0.113.80', 443, 'www.casino.example', t),       # bob: in no policy
        tls('192.0.2.12', 50010, '203.0.113.80', 443, 'casino.example', t),           # carol: shared
        tls('192.0.2.10', 50011, '203.0.113.82', 443, 'play.example', t),             # alice: games, not hers
        tls('192.0.2.14', 50003, '203.0.113.81', 443, 'PLAY.example.', t),            # grace: games, hers: cut
        tls('2001:db8::10', 50004, '2001:db8:5::80', 443, 'bet.example', t),          # alice over IPv6: cut
        tls('192.0.2.30', 50005, '203.0.113.80', 443, 'casino.example', t),           # frank, the web GUI open too: cut
        tls('192.0.2.10', 50012, '203.0.113.83', 443, 'www.safe.casino.example', t),  # an exception covers it
        tls('192.0.2.10', 50006, '192.0.2.1', 8443, 'casino.example', t),             # the firewall's own end
        tls('192.0.2.10', 50013, '203.0.113.84', 443, '203.0.113.84', t),             # an address, no name
        tls('192.0.2.10', 50014, '203.0.113.85', 443, 'casino.example', now - 600),   # before alice's mapping
        '{"event_type":"tls","sni":"broken', '\n')
    summary = w.once(now=now + 2)
    check(sorted(killed) == ['00000000000000b1', '00000000000000b2', '00000000000000b4', '00000000000000b5', '00000000000000b6'],
          'the first test by SNI: alice\'s connections cut, both halves, IPv4 and IPv6, grace\'s and frank\'s - bob\'s, '
          'the shared address\'s, the excepted name\'s and another category\'s not: %r' % (sorted(killed),))
    check('00000000000000b6' in killed and '00000000000000b7' not in killed,
          'sni: a held user with the firewall\'s web GUI open - which any client may open - cut all the same, the '
          'GUI\'s own connection never: %r' % (sorted(killed),))
    check(summary['refused'] == {'before its mapping': 1, 'an end of the firewall': 1},
          'sni: refused, each for its reason - none let off for managing the firewall: %r' % (summary['refused'],))
    check(summary['connections'] == 4 and summary['cut'] == 5 and summary.get('dropped') == 5 and len(hw) == 1 and hw[0][0] == 0
          and len(hw[0][1]) == 5 and ('tcp', [('192.0.2.14', 50003), ('203.0.113.81', 443)]) in hw[0][1],
          'sni: four connections, five states, dropped in hardware once, with each state\'s ends, before the kills: %r %r'
          % (summary, hw))
    check(w.state['totals'] == {P_STAFF: 3, P_GRACE: 1}, 'sni: each cut counted for its policy: %r' % (w.state['totals'],))
    check(len(said) == 5 and any('Staff: no gambling: 192.0.2.10:50001 -> www.casino.example (casino.example, in gambling) '
                                 'cut (2 states)' == s for s in said)
          and any(s.startswith('Grace: no games: 192.0.2.14:50003 -> play.example') for s in said)
          and not any('alice' in s or 'grace -' in s for s in said) and any('dropped in hardware' in s for s in said),
          'sni: one line a connection, the policy, the address and the name - no user\'s name: %r' % (said,))

    # the user's name only with os-useridentity's Log user names on
    config(names='1')
    said.clear()
    killed.clear()
    log(tls('192.0.2.10', 50007, '203.0.113.80', 443, 'casino.example', time.time()))
    w.once(now=now + 4)
    check(killed == ['00000000000000b9'] and any(s.endswith(' - user alice') for s in said),
          'sni: with Log user names on in User Identity, the line names the user: %r' % (said,))

    # the TLS log without the server name: nothing read, the log taken from its end when it is back
    config(custom='ja4')
    killed.clear()
    log(tls('192.0.2.10', 50001, '203.0.113.80', 443, 'casino.example', time.time()))
    w.once(now=now + 6)
    check(not w.state.get('since') and killed == [] and 'has no server name' in sni_cut.english(w.message({})),
          'sni: the TLS log without the server name - nothing read, and the page says what is missing')
    config()
    w.once(now=now + 8)
    w.once(now=now + 10)
    check(killed == [], 'sni: the server name logged again - from the log\'s end, the line written meanwhile not cut')

    # a rotation: the old log's rest first, then the new one from its start
    log(tls('192.0.2.10', 50001, '203.0.113.80', 443, 'casino.example', time.time()))
    os.replace(sni_cut.EVE, sni_cut.EVE + '.0')
    log(tls('192.0.2.14', 50003, '203.0.113.81', 443, 'play.example', time.time()))
    w.once(now=now + 12)
    check(sorted(killed) == ['00000000000000b1', '00000000000000b2', '00000000000000b4'],
          'sni: rotated - the old log\'s rest and the new log both read: %r' % (sorted(killed),))

    # the budget of a reading: the rest at the next, from that line
    killed.clear()
    sni_cut.BUDGET = 1
    t = time.time()
    log(tls('192.0.2.10', 50001, '203.0.113.80', 443, 'casino.example', t), tls('192.0.2.14', 50003, '203.0.113.81', 443, 'play.example', t))
    w.once(now=now + 14)
    first = sorted(killed)
    w.once(now=now + 16)
    check(first == ['00000000000000b1', '00000000000000b2'] and sorted(killed) == ['00000000000000b1', '00000000000000b2', '00000000000000b4'],
          'sni: one connection at a reading - the second at the next: %r %r' % (first, sorted(killed)))
    sni_cut.BUDGET = 200
    w.save()            # the record the page's grid reads: each policy's cuts

    # the groups unreadable: a user row's user (grace) cut all the same, a group row's (alice) not, and said
    write(policies.GROUPS, '[1')
    killed.clear()
    t = time.time()
    log(tls('192.0.2.10', 50001, '203.0.113.80', 443, 'casino.example', t), tls('192.0.2.14', 50003, '203.0.113.81', 443, 'play.example', t))
    w.who_at = None
    w.once(now=now + 17)
    check(killed == ['00000000000000b4'] and 'no group row holds anyone' in sni_cut.english(w.message({})),
          'sni: the groups unreadable - grace (a user row) cut all the same, alice (a group row) not, and said: %r' % (killed,))
    write(policies.GROUPS, json.dumps(GROUPS))
    w.who_at = None

    # an address the firewall depends on (frank's, a DNS server of its resolv.conf): never held, never cut
    write(ids_list.RESOLV, 'nameserver 192.0.2.30\n')
    killed.clear()
    t = time.time()
    log(tls('192.0.2.30', 50005, '203.0.113.80', 443, 'casino.example', t), tls('192.0.2.14', 50003, '203.0.113.81', 443, 'play.example', t))
    w.own_at = None
    w.once(now=now + 17.5)
    check(killed == ['00000000000000b4'] and '192.0.2.30' not in w.resolved['addresses'],
          'sni: a DNS server of the firewall\'s - an address that may stand for many clients - never held, never cut: %r' % (killed,))
    os.unlink(ids_list.RESOLV)
    w.own_at = None

    # no one held: the log passed over unread
    write(policies.MAP, json.dumps({'version': 1, 'map': {}}))
    killed.clear()
    log(tls('192.0.2.10', 50001, '203.0.113.80', 443, 'casino.example', time.time()))
    w.who_at = None
    w.once(now=now + 18)
    check(killed == [] and w.state['offset'] == os.path.getsize(sni_cut.EVE), 'sni: no one held - the log passed over, nothing cut')
    write(policies.MAP, json.dumps(identity_map(now)))

    # the firewall's addresses not read: nothing cut
    ids_list.ifconfig_text = lambda: None
    w2 = sni_cut.Watch()
    w2.once(now=now + 20)
    log(tls('192.0.2.10', 50001, '203.0.113.80', 443, 'casino.example', time.time()))
    w2.once(now=now + 22)
    check(killed == [] and 'could not be read' in sni_cut.english(w2.message({})),
          'sni: the firewall\'s addresses not read - nothing cut, and said')
    ids_list.ifconfig_text = lambda: IFCONFIG

    # config.xml that cannot be read: what was read last stands, and it is asked again at the next reading; a run
    # that never read it cuts nothing, and keeps its place in the log
    config()
    w2 = sni_cut.Watch()
    w2.once(now=now + 22)
    with open(sni_cut.CONFIG) as fh:
        whole = fh.read()
    write(sni_cut.CONFIG, whole[:80])
    log(tls('192.0.2.10', 50001, '203.0.113.80', 443, 'casino.example', time.time()))
    w2.once(now=now + 23)
    check(w2.conf['policies']['on'] and killed, 'sni: config.xml not read - what it said before stands, the connection is cut')
    killed.clear()
    w2.save()
    fresh, place = sni_cut.Watch(), w2.state['offset']
    log(tls('192.0.2.10', 50001, '203.0.113.80', 443, 'casino.example', time.time()))
    fresh.once(now=now + 23)
    check(killed == [] and place and fresh.state['offset'] == place and fresh.state['since'] and not fresh.changed,
          'sni: config.xml not read, and never by this run - nothing cut, its place in the log kept')
    write(sni_cut.CONFIG, whole)
    fresh.once(now=now + 23)
    check(killed != [], 'sni: config.xml read again - the connection of the line logged meanwhile is cut')
    killed.clear()

    # the IPv4 TLS lines come from the firewall's own (WAN) address alone - Suricata sees the users after NAT,
    # though its settings do not show it: the line says so; one line from a client's own address ends that.
    # Counted from the settings' last change (the lines of clients read above counted before it)
    config()
    killed.clear()
    w3 = sni_cut.Watch()
    w3.reload(now + 24)
    w3.at_end()

    def nat_lines():
        return [tls('198.51.100.2', 61000 + i, '203.0.113.80', 443, 'casino.example', time.time()) for i in range(sni_cut.NAT_LINES)]
    log(*nat_lines()[:-1])
    w3.once(now=now + 24)
    check('after NAT' not in sni_cut.english(w3.message({})), 'sni: fewer IPv4 lines from the firewall\'s own address than NAT_LINES - nothing said yet')
    log(*nat_lines()[-1:])
    w3.once(now=now + 25)
    text = sni_cut.english(w3.message({}))
    check('sees the users after NAT' in text and killed == [],
          'sni: IPv4 lines from the firewall\'s own address alone - the line says the users are seen after NAT: %r' % (text,))
    log(tls('192.0.2.11', 50002, '203.0.113.80', 443, 'casino.example', time.time()))
    w3.once(now=now + 26)
    check('after NAT' not in sni_cut.english(w3.message({})), 'sni: a line from a client\'s own address - the users are seen, nothing said')
    # the settings show it - the Intrusion Detection on WAN alone: said on the tab, not again in the line; and
    # the reading goes on, IPv6 being seen as it is
    config(listen='wan')
    log(*nat_lines(), tls('2001:db8::10', 50004, '2001:db8:5::80', 443, 'bet.example', time.time()))
    w3.once(now=now + 28)
    check(killed == ['00000000000000b5'] and 'after NAT' not in sni_cut.english(w3.message({}))
          and 'after NAT' in policies.english(policies.page(policies.config_root(sni_cut.CONFIG))['sni']['problem']),
          'sni: the Intrusion Detection on WAN alone - said on the tab once, and alice\'s IPv6 connection cut all the same: %r' % (killed,))
    config()

    # the minute's run and the page's: a JSON answer, the record kept; off: nothing read
    answer = quiet_main('--for', '0')
    check('message' in answer and 'connections cut now' in answer['message'], 'sni: a run prints its line: %r' % (answer,))
    check('message' in quiet_main('--status'), 'sni: --status gives the last run\'s record')
    # the minute's run begun with the Intrusion Detection off, turned on while it runs: the run sees the change
    # and reads from it - a connection opened then is cut by the same run, not left to the next minute's, which
    # would begin at the log's end, after the connection's one TLS line
    config(ids='0')
    real_time = sni_cut.time
    clock = {'at': real_time.monotonic(), 'naps': 0}

    def nap(seconds):
        clock['at'] += seconds
        clock['naps'] += 1
        if clock['naps'] == 1:
            config()
        elif clock['naps'] == 2:
            log(tls('192.0.2.10', 50001, '203.0.113.80', 443, 'www.casino.example', time.time()))

    sni_cut.time = types.SimpleNamespace(time=real_time.time, monotonic=lambda: clock['at'], sleep=nap)
    del killed[:]
    try:
        answer = quiet_main('--for', '10')
    finally:
        sni_cut.time = real_time
    check(sorted(killed) == ['00000000000000b1', '00000000000000b2'] and clock['naps'] >= 3,
          'sni: the Intrusion Detection turned on during the minute\'s run - the run goes on, and a connection opened '
          'then is cut by it: %r %r %r' % (sorted(killed), clock['naps'], answer))
    config(on='0')
    answer = quiet_main()
    check('off: nothing is cut by server name' in answer['message'], 'sni: off - said: %r' % (answer,))
    out = io.StringIO()
    with redirect_stdout(out):
        policies.main([])
    check(json.loads(out.getvalue())['policies'][P_STAFF]['cut'] >= 2, 'policies.py: the cuts of the policy, from sni_cut.py\'s record')
    del ja4_cut._hwdrop[ja4_cut.HWDROP]


def removal_tests(tmp):
    """The removers' loop takes a policy of the users out of Unbound too: their ids share the prefix."""
    shell = shutil.which('sh')
    if shell is None:
        print('  (removal_tests: no sh here - not run)')
        return
    pid = 'f188da6c-137b-41dd-b504-0123456789ab'
    log, dnsbl, lock = (os.path.join(tmp, n) for n in ('log', 'dnsbl.json', 'core.lock'))
    fakes = {'lockf': '#!/bin/sh\necho "lockf $*" >> "%s"\nexit 0\n' % log,
             'configctl': '#!/bin/sh\n[ "$1" = -w ] && shift 2\necho "configctl $*" >> "%s"\n: > "%s"\n' % (log, dnsbl)}
    for name, text in fakes.items():
        path = os.path.join(tmp, name)
        write(path, text)
        os.chmod(path, 0o755)
    for script in ('install/uninstall.sh', 'pkg/post-deinstall.sh'):
        text = open(os.path.join(ROOT, script), encoding='utf-8').read()
        start = text.index('\ntries=0\n') + 1
        body = text[start:text.index('\ndone\n', start) + len('\ndone\n')]
        for real, fake in (('/usr/bin/lockf', os.path.join(tmp, 'lockf')), ('/tmp/unbound-download_blocklists.tmp', lock),
                           ('/var/unbound/data/dnsbl.json', dnsbl), ('/usr/local/sbin/configctl', os.path.join(tmp, 'configctl'))):
            body = body.replace(real, fake.replace(os.sep, '/'))
        if os.path.join(tmp, 'configctl').replace(os.sep, '/') not in body:
            body = body.replace(' configctl ', ' ' + os.path.join(tmp, 'configctl').replace(os.sep, '/') + ' ')
        for holding, want in (('{"data":{"casino.example":[{"bl":"ut1_gambling","wildcard":true,"idx":"%s"}]},'
                               '"config":{"%s":{}}}' % (pid, pid), 1),
                              ('{"data":{"x.example":[{"idx":"owner"}]},"config":{"owner":{"description":"f188da6c-137b"}}}', 0)):
            if os.path.exists(log):
                os.unlink(log)
            write(dnsbl, holding)
            subprocess.run([shell, '-c', body], capture_output=True, text=True, timeout=60)
            calls = open(log).read().splitlines() if os.path.exists(log) else []
            check(calls.count('configctl unbound dnsbl') == want,
                  '%s: %s: %r' % (script, 'a policy of the users only - rebuilt until gone' if want else
                                  'only the owner\'s policies - nothing rebuilt', calls))


def config_tests():
    cron = open(os.path.join(SRC, 'etc', 'cron.d', 'blocklists'), encoding='utf-8').read()
    check('* * * * * root /usr/local/opnsense/scripts/blocklists/sni_cut.py --for 58 > /dev/null 2>&1' in cron,
          'cron: sni_cut.py through every minute')
    actions = open(os.path.join(SRC, 'opnsense', 'service', 'conf', 'actions.d', 'actions_blocklists.conf'), encoding='utf-8').read()
    for name, command in (('sni', 'sni_cut.py'), ('policies', 'policies.py')):
        block = actions.split('[%s]' % name, 1)[1].split('\n\n', 1)[0] if '[%s]' % name in actions else ''
        check('command:/usr/local/opnsense/scripts/blocklists/%s\n' % command in block and 'parameters:\n' in block
              and 'errors:no' in block and 'type:script_output' in block, 'configd: [%s] runs %s, no parameter' % (name, command))
    for script in ('sni_cut.py', 'policies.py'):
        with open(os.path.join(SRC, 'opnsense', 'scripts', 'blocklists', script), encoding='utf-8') as fh:
            check(fh.readline().startswith('#!/usr/local/bin/python3'), '%s: a script (#!), so the package gives it 0755' % script)
    model = open(os.path.join(SRC, 'opnsense', 'mvc', 'app', 'models', 'OPNsense', 'BlockLists', 'BlockLists.xml'), encoding='utf-8').read()
    check(re.search(r'<policies type="BooleanField">\s*<Required>Y</Required>\s*<Default>0</Default>', model) is not None
          and '<version>1.1.0</version>' in model, 'model: the policies\' switch off by default; version 1.1.0')
    check(categories.POLICY_PREFIX == policies.categories.POLICY_PREFIX == 'f188da6c-137b-41dd-b504-'
          and "grep -qF '\"f188da6c-137b-41dd-b504-' /var/unbound/data/dnsbl.json" in open(os.path.join(ROOT, 'install', 'uninstall.sh')).read()
          and "grep -qF '\"f188da6c-137b-41dd-b504-' /var/unbound/data/dnsbl.json" in open(os.path.join(ROOT, 'pkg', 'post-deinstall.sh')).read(),
          'the removers look for every policy of the plugin\'s by the prefix')


def main():
    tmp = tempfile.mkdtemp(prefix='blocklists-policies-')
    saved = (ids_list.ifconfig_text, categories.URLOPEN, categories.configctl, categories.core_busy, categories.say,
             categories.RELOAD_TIMEOUT, ids_list.RESOLV, ids_list.ROUTERS)
    # the firewall's resolv.conf and dynamic gateways: none, unless a test writes them (this machine's not read)
    ids_list.RESOLV = os.path.join(tmp, 'resolv.conf')
    ids_list.ROUTERS = (os.path.join(tmp, '*_router'), os.path.join(tmp, '*_routerv6'))
    try:
        for name, test in (('policies', policies_tests), ('handler', handler_tests), ('run', run_tests),
                           ('sni', sni_tests), ('removal', removal_tests)):
            os.makedirs(os.path.join(tmp, name))
            test(os.path.join(tmp, name))
        config_tests()
    finally:
        (ids_list.ifconfig_text, categories.URLOPEN, categories.configctl, categories.core_busy, categories.say,
         categories.RELOAD_TIMEOUT, ids_list.RESOLV, ids_list.ROUTERS) = saved
        shutil.rmtree(tmp, ignore_errors=True)
    print('%d of %d checks failed' % (len(FAILED), CHECKS[0]) if FAILED else '%d checks passed' % CHECKS[0])
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
