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
"""The web policies by user (top-04, 2026-11-19): who each policy holds now, from what os-useridentity
publishes - for Unbound's blocklist (categories.py and its handler) and for the cut by server name
(sni_cut.py) - and, run, what the page's grid shows of them.

    policies.py     each policy's addresses now and the connections its cut by server name cut, as one
                    JSON object (configctl blocklists policies)

A POLICY is a row of Block Lists' policies (BlockLists.xml, policies.policy): a description, rows of
os-useridentity's - its groups and its users, by their uuid - and UT1 categories. It applies while
Block Lists and "Web policies by user" (general.policies, off by default) are on and the row is enabled.
Its users are blocked from its categories by DNS, through Unbound's blocklist (categories.py writes their
addresses into ACTIVE, the handler gives them to Unbound), and by the server name their TLS clients send
(sni_cut.py). A user several policies hold is blocked from all their categories; the exceptions of the
Web categories tab apply to every policy, as to the categories for every client.

WHO, from os-useridentity's own files, as it makes its own tables from them (its engine.tables()): its
live map, /var/db/os-useridentity/map.json - each address with the user its domain controller last saw
logging on from it - and what the directory said of each user's groups, groups.json - the group rows
each user is in, by their names in lower case. A group row of a policy holds the users the directory put
in that group, a user row that user.

AN ADDRESS IS HELD AS ITS USER'S, with everything that reaches the firewall from it: what stands behind
it - the devices behind a router or NAT inside the network, the clients of a proxy or of a DNS forwarder,
those of a laptop sharing its connection - is filtered as that user, from one logon of that user's on it
until os-useridentity ends the mapping. os-useridentity marks an address shared only when a second
user's logon comes from it, and the devices behind such an address make none; its Never map is where such
an address belongs. Held, each of these:

- mapped now, its expiry not passed - a mapping os-useridentity has not taken out yet is not one;
- to one user: an address another user was mapped to within os-useridentity's lifetime too (its
  "shared" mark, a terminal server or a runas) is held by no policy;
- by a row switched on in os-useridentity, os-useridentity installed and on;
- never an address of the firewall's own (ifconfig, its virtual IPs, its NAT's external addresses) -
  os-useridentity maps none, and none is held here either; where they cannot be read, none at all;
- never one the firewall depends on, as ids_list.py's guard reads them (infrastructure()): its gateways
  and their monitors, its DNS servers and Unbound's forwarding servers, its VPN peers given by address -
  each may stand for many clients, whoever logs on at its console.

os-useridentity not installed, off, or its map unreadable or of a form not known here: no address is
held, and the page says why. Nothing here writes; it prints one JSON object and exits 0.
"""
import ipaddress
import json
import os
import re
import sys
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import categories                                                        # noqa: E402
import config_xml                                                        # noqa: E402
import cut                                                               # noqa: E402
from categories import T, english                                       # noqa: E402

IDENTITY_STATE = '/var/db/os-useridentity'
MAP = os.path.join(IDENTITY_STATE, 'map.json')          # os-useridentity's live map (engine.py)
GROUPS = os.path.join(IDENTITY_STATE, 'groups.json')    # what its directory said of each user (collector.py)
IDENTITY_SCRIPTS = '/usr/local/opnsense/scripts/useridentity'   # where os-useridentity is installed
SNI_STATUS = '/var/db/os-blocklists/sni/status.json'    # sni_cut.py's record: its cuts, by policy
LIFETIME = 480          # os-useridentity's default lifetime of a mapping, minutes, where config.xml has none
UPSTREAM = ('dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp')     # an interface's address (and gateway) given by its upstream
# addresses one policy of Unbound's for the users may hold - the handler's NETS, the same (test-policies.py
# checks it): Unbound's module tries them one by one at every query of a name the policy holds
NETS = 2048
UUID = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z')


def text_of(node, tag, default=''):
    if node is None:
        return default
    found = node.findtext(tag)
    return default if found is None else found.strip()


def split(text):
    return [item for item in re.split(r'[\s,]+', text or '') if item]


def minutes(text, default, low, high):
    try:
        value = int(text)
    except (TypeError, ValueError):
        return default
    return value if low <= value <= high else default


def read(root):
    """What config.xml says of the policies (root: its ElementTree root, or None where it could not be
    read): {'on', 'switch', 'enabled', 'rows', 'identity'}. on: Block Lists and the switch both on. rows:
    every policy, {uuid, enabled, description, users (uuids, lower case), categories (ids)}. identity:
    os-useridentity's settings - {'installed', 'configured', 'enabled', 'lifetime' (seconds), 'log_names',
    'rows': {uuid: {kind, name, key (the name in lower case), alias, enabled}}}."""
    identity = {'installed': os.path.isdir(IDENTITY_SCRIPTS), 'configured': False, 'enabled': False,
                'lifetime': LIFETIME * 60, 'log_names': False, 'rows': {}}
    out = {'on': False, 'switch': False, 'enabled': False, 'rows': [], 'identity': identity}
    if root is None:
        return out
    general = root.find('OPNsense/BlockLists/general')
    out['enabled'] = text_of(general, 'enabled', '1') == '1'
    out['switch'] = text_of(general, 'policies', '0') == '1'
    out['on'] = out['enabled'] and out['switch']
    for node in root.findall('OPNsense/BlockLists/policies/policy'):
        uuid = (node.get('uuid') or '').strip()
        if not UUID.match(uuid):
            continue
        out['rows'].append({
            'uuid': uuid.lower(),
            'enabled': text_of(node, 'enabled', '1') == '1',
            'description': categories.plain(text_of(node, 'description'), 255),
            'users': [u.lower() for u in split(text_of(node, 'users')) if UUID.match(u)],
            'categories': [c for c in split(text_of(node, 'categories')) if categories.ID.match(c)],
        })
    ident = root.find('OPNsense/UserIdentity')
    if ident is not None:
        own = ident.find('general')
        identity.update(configured=True, enabled=text_of(own, 'enabled', '0') == '1',
                        lifetime=minutes(text_of(own, 'lifetime'), LIFETIME, 5, 10080) * 60,
                        log_names=text_of(own, 'log_names', '0') == '1')
        for kind, path in (('group', 'groups/group'), ('user', 'users/user')):
            for node in ident.findall(path):
                uuid = (node.get('uuid') or '').strip()
                name = text_of(node, 'name')
                if not UUID.match(uuid) or not name:
                    continue
                identity['rows'][uuid.lower()] = {
                    'kind': kind, 'name': categories.plain(name, 128), 'key': name.lower(),
                    'alias': categories.plain(text_of(node, 'alias'), 64),
                    'enabled': text_of(node, 'enabled', '1') == '1',
                }
    return out


def identity_files(map_path=None, groups_path=None):
    """(the map's entries {address: entry}, the groups {user: {'in': [row names, lower case]}}, error,
    note): error a T() where os-useridentity's map could not be read or is of a form not known here -
    nothing is held then; note a T() where only its groups could not be read - a user row holds its user all
    the same, a group row no one. No map yet is no one mapped; no groups yet is no user in a group."""
    try:
        with open(map_path or MAP, encoding='utf-8') as handle:
            data = json.load(handle)
    except FileNotFoundError:
        data = {'version': 1, 'map': {}}
    except (OSError, ValueError):
        return {}, {}, T('the map of User Identity could not be read'), None
    if not isinstance(data, dict) or data.get('version') != 1 or not isinstance(data.get('map'), dict):
        return {}, {}, T('the map of User Identity is of a form not known here'), None
    try:
        with open(groups_path or GROUPS, encoding='utf-8') as handle:
            found = json.load(handle)
        users = found.get('users') if isinstance(found, dict) else None
    except FileNotFoundError:
        users = {}
    except (OSError, ValueError):
        users = None
    if not isinstance(users, dict):
        return data['map'], {}, None, T('the groups of User Identity could not be read: no group row holds anyone')
    return data['map'], users, None, None


def number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def shared(entry, user, now, lifetime):
    """Whether another user was put on the address within the lifetime: os-useridentity's own test."""
    others = entry.get('others')
    if not isinstance(others, dict):
        return False
    return any(str(other).strip().lower() != user and number(last) is not None and last > now - lifetime
               for other, last in others.items())


def address_of(text):
    """The address as pf and Unbound write it (an IPv4-mapped one as IPv4), or None."""
    try:
        address = ipaddress.ip_address(str(text).strip())
    except ValueError:
        return None
    mapped = getattr(address, 'ipv4_mapped', None)
    return str(mapped or address)


def one_address(text):
    """The address a field names - an address, or a network of one address - as address_of() writes it, or
    None."""
    try:
        network = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        return None
    return address_of(network.network_address) if network.num_addresses == 1 else None


def problem(conf, error=None):
    """Why no policy holds anyone now, a T(), or None."""
    identity = conf['identity']
    if not identity['installed']:
        return T('User Identity (os-useridentity) is not installed: no policy holds anyone')
    if not identity['enabled']:
        return T('User Identity is off: no policy holds anyone')
    return error


def resolve(conf, entries, groups, now, own=None, depends=None):
    """Who each enabled policy holds now: {'addresses': {address: {'user', 'policies' (uuids, in the
    order of config.xml), 'categories' (ids), 'first' (when the address was mapped to this user)}},
    'per_policy': {uuid: addresses}, 'left_out': {why: count}}. own: a collection the firewall's own
    addresses are `in`, or None where they could not be read - then nothing is held. depends: one the
    addresses the firewall depends on are `in` (infrastructure()), never held."""
    out = {'addresses': {}, 'per_policy': {}, 'left_out': {}}
    identity = conf['identity']
    rows = [row for row in conf['rows'] if row['enabled'] and row['users'] and row['categories']]
    if not conf['on'] or not rows or not identity['installed'] or not identity['enabled']:
        return out
    for row in rows:
        out['per_policy'][row['uuid']] = 0
    if own is None:
        out['left_out']['own'] = len(entries)
        return out
    lifetime = identity['lifetime']

    def left(why):
        out['left_out'][why] = out['left_out'].get(why, 0) + 1

    for where, entry in sorted(entries.items()):
        address = address_of(where)
        if address is None or not isinstance(entry, dict):
            left('not an address')
            continue
        user = str(entry.get('user') or '').strip().lower()
        expires, first = number(entry.get('expires')), number(entry.get('first'))
        if not user or first is None:
            left('not an address')
            continue
        if expires is None or expires <= now:
            left('expired')
            continue
        if shared(entry, user, now, lifetime):
            left('shared')
            continue
        if address in own:
            left('own')
            continue
        if depends is not None and address in depends:
            left('depends')         # a gateway, a DNS server or a VPN peer: it may stand for many clients
            continue
        known = groups.get(user) if isinstance(groups.get(user), dict) else {}
        member = {str(g).strip().lower() for g in (known.get('in') or []) if isinstance(g, str)}
        held, cids = [], []
        for row in rows:
            for uid in row['users']:
                r = identity['rows'].get(uid)
                if r is None or not r['enabled']:
                    continue
                if (r['kind'] == 'group' and r['key'] in member) or (r['kind'] == 'user' and r['key'] == user):
                    held.append(row['uuid'])
                    cids += [c for c in row['categories'] if c not in cids]
                    break
        if held:
            out['addresses'][address] = {'user': user, 'policies': held, 'categories': cids, 'first': first}
            for uuid in held:
                out['per_policy'][uuid] += 1
    return out


def own_addresses(root):
    """The firewall's own addresses, as ids_list.py reads them - every interface's (ifconfig -a), and its
    virtual IPs and the external addresses of its 1:1 and outbound NAT (config.xml) - as a cut.Matcher;
    None where ifconfig cannot be read."""
    import ids_list                     # here: it imports categories, as this module does
    text = ids_list.ifconfig_text()
    if text is None:
        return None
    addresses, _networks = ids_list.interfaces_of(text)
    return cut.Matcher(sorted(addresses) + (ids_list.from_config(root)['own'] if root is not None else []))


def own_networks():
    """The networks the firewall's interfaces are on (ifconfig -a), as a cut.Matcher - an address beyond
    them is reached through a gateway; None where ifconfig cannot be read."""
    import ids_list                     # here: it imports categories, as this module does
    text = ids_list.ifconfig_text()
    if text is None:
        return None
    _addresses, networks = ids_list.interfaces_of(text)
    return cut.Matcher(sorted(networks))


def infrastructure(root):
    """What the firewall depends on, as ids_list.py's guard reads it, as a cut.Matcher: its gateways and
    their monitors, its DNS servers (System's and resolv.conf's), Unbound's forwarding servers and its VPN
    peers given by address (config.xml), and its dynamic gateways (/tmp, as OPNsense keeps them). Each may
    stand for many clients - a router, a DNS forwarder - so no policy holds one, whoever logs on at it.
    Single addresses only: a network there - a VPN connection's remote addresses written 0.0.0.0/0 for
    any peer - is no one host, and would leave every address out."""
    import ids_list                     # here: it imports categories, as this module does
    found = ids_list.from_config(root)['depends'] if root is not None else []
    found = found + ids_list.read_files(ids_list.ROUTERS[0], ids_list.networks_in) \
        + ids_list.read_files(ids_list.ROUTERS[1], ids_list.networks_in) + ids_list.read_files(ids_list.RESOLV, ids_list.nameservers)
    return cut.Matcher(sorted({one_address(n) for n in found} - {None}))


def unbound_users(resolved, entries, general, present):
    """What the handler gives Unbound for the policies, and how many addresses are left out of it:
    ({archive: {'categories': [ids], 'nets': {'4': [...], '6': [...]}}}, over) - for each archive a policy
    blocks whose file is kept (present), the addresses of the users it holds, each family apart and each an
    address of its own (/32, /128), as one policy of Unbound's takes networks of one family and one size;
    an archive the categories for every client apply already (general) is left out - every client is
    blocked from it. At most NETS addresses a policy, the lowest: over counts the addresses left out of one
    at least, which only the cut by server name holds then. entries: the catalogue
    (categories.catalogue()), which says each category's archive."""
    found, given = {}, {}
    for address, held in sorted(resolved['addresses'].items()):
        family = '6' if ':' in address else '4'
        for cid in held['categories']:
            entry = entries.get(cid)
            if entry is None or entry['refused']:
                continue
            archive = entry['archive']
            if archive in general or archive not in present:
                continue
            item = found.setdefault(archive, {'categories': [], 'nets': {}})
            if cid not in item['categories']:
                item['categories'].append(cid)
            net = address + ('/128' if family == '6' else '/32')
            seen = given.setdefault((archive, family), set())
            if net not in seen:
                seen.add(net)
                item['nets'].setdefault(family, []).append(net)
    over = set()
    for item in found.values():
        item['categories'].sort()
        for family in item['nets']:
            nets = sorted(item['nets'][family], key=lambda n: ipaddress.ip_network(n))
            over.update(n.split('/')[0] for n in nets[NETS:])
            item['nets'][family] = nets[:NETS]
    return dict(sorted(found.items())), len(over)


def sni_problem(root):
    """Why the cut by server name reads nothing, a T(), or None: the Intrusion Detection off, or its TLS
    log off or without the server name - Suricata writes it with sni among Eve TLS custom logging, which
    overrides extended where it is set (OPNsense's own help), or with Eve TLS extended logging. sni alone in
    custom is said first: extended logging writes every client's certificate fields too, and either keeps
    every client's server names for as long as the Intrusion Detection keeps its logs."""
    ids = root.find('OPNsense/IDS/general') if root is not None else None
    if ids is None or text_of(ids, 'enabled', '0') != '1':
        return T('the Intrusion Detection is off: no server name is read, so nothing is cut by it')
    if text_of(ids, 'eveLog/tls/enable', '0') != '1':
        return T('the Intrusion Detection does not log TLS (Enable eve TLS logging): no server name is read')
    custom = [c.strip().lower() for c in text_of(ids, 'eveLog/tls/custom').split(',') if c.strip()]
    if (custom and 'sni' not in custom) or (not custom and text_of(ids, 'eveLog/tls/extended', '0') != '1'):
        # one literal: tools/check-strings.py takes each msgid of this file as it is written, one at a time
        return T('the TLS log of the Intrusion Detection has no server name: add sni to Eve TLS custom logging, or turn on Eve TLS extended logging, which writes the certificates too')
    return None


def dns_problem(root):
    """Why the DNS part most likely holds no domain member, a T(), or None. Unbound knows a client by the
    address its query comes from (OPNsense's Unbound module: the reply's address), so a policy holds by DNS
    only a client that asks Unbound itself. A domain member that asks its domain controllers - the usual
    setting of an Active Directory network - reaches Unbound from a domain controller's address, which
    os-useridentity never maps. Said where User Identity names its domain controllers and Unbound sends
    nothing to any of them: no entry of Query Forwarding (DNS over TLS or forward, switched on) has one as
    its server, and Use System Nameservers is off or names none - a firewall whose Unbound forwards to the
    domain controllers is one its members may ask."""
    ident = root.find('OPNsense/UserIdentity/general') if root is not None else None
    dcs = {one_address(a) for a in split(text_of(ident, 'domain_controllers'))} - {None}
    if not dcs:
        return None
    servers = [text_of(dot, 'server') for dot in root.findall('OPNsense/unboundplus/dots/dot') if text_of(dot, 'enabled', '1') == '1']
    if text_of(root, 'OPNsense/unboundplus/forwarding/enabled') == '1':
        servers += [element.text or '' for element in root.findall('system/dnsserver')]
    if dcs & {one_address(s) for s in servers}:
        return None
    # one literal: tools/check-strings.py takes each msgid of this file as it is written, one at a time
    return T("no Query Forwarding of Unbound DNS goes to the domain controllers of User Identity: domain members that ask their domain controllers for DNS - the usual setting of an Active Directory network - reach Unbound from those, and by DNS no policy holds them. Point their DNS at the firewall and forward the domain's zones to the domain controllers there, or rely on the cut by server name")


def nat_problem(root):
    """Why the cut by server name sees no user's IPv4 connection though it reads the TLS log, a T(), or
    None: the Intrusion Detection listens only on interfaces that lead to a gateway - wan (OPNsense's
    default for its Interfaces), one with a gateway set, or one whose address and gateway come from upstream
    (DHCP, PPPoE) - while outbound NAT is not off. There Suricata sees a user's IPv4 connection after NAT,
    from the firewall's own address, which no policy holds; IPv6, not translated, it still sees as it is,
    so this is said and the reading goes on."""
    ids = root.find('OPNsense/IDS/general') if root is not None else None
    if ids is None or text_of(ids, 'enabled', '0') != '1' or text_of(root, 'nat/outbound/mode') == 'disabled':
        return None
    listen = [n for n in re.split(r'[\s,]+', text_of(ids, 'interfaces', 'wan')) if n]
    for name in listen:
        node = root.find('interfaces/' + name) if re.match(r'^[A-Za-z0-9_]{1,32}\Z', name) else None
        if name != 'wan' and not (node is not None and (text_of(node, 'gateway') or text_of(node, 'ipaddr') in UPSTREAM)):
            return None
    if not listen:
        return None
    # one literal, as above
    return T("the Intrusion Detection listens only on interfaces that lead to a gateway (its Interfaces, WAN by default): it sees the users' IPv4 connections after NAT, from the firewall's own address, so none of them is cut by server name - add the interfaces the users are on")


def totals():
    """sni_cut.py's cuts, {policy uuid: connections}, as its record keeps them."""
    record = categories.load(SNI_STATUS, {})
    found = record.get('totals') if isinstance(record, dict) else None
    return {k: v for k, v in found.items() if isinstance(k, str) and isinstance(v, int)} if isinstance(found, dict) else {}


def config_root(path=None):
    """config.xml's root element, or None where it cannot be read."""
    try:
        return config_xml.root(path or categories.CONFIG)
    except (OSError, ET.ParseError):
        return None


def now_of(conf, root, now=None):
    """(resolve()'s answer for now, why or None): os-useridentity's files read, and the firewall's own
    addresses and those it depends on where a policy may hold anyone. why: why no policy holds anyone - or,
    its groups unreadable, why no group row does, its user rows holding their users all the same."""
    now = time.time() if now is None else now
    entries, groups, error, note = identity_files()
    why = problem(conf, error)
    may = conf['on'] and entries and why is None
    own = own_addresses(root) if may else cut.Matcher([])
    if own is None:
        why = T('the firewall addresses could not be read: no policy holds anyone')
    depends = infrastructure(root) if may else None
    return resolve(conf, entries if why is None else {}, groups, now, own, depends), why or note


def page(root):
    """The Web policies tab's state, for status.py: the switch, os-useridentity's, the DNS part's and the cut
    by server name's, and the rows' counts - never a user's name or address."""
    conf = read(root)
    resolved, why = now_of(conf, root)
    rows = [r for r in conf['rows'] if r['enabled']]
    record = categories.load(SNI_STATUS, {})
    record = record if isinstance(record, dict) else {}
    last = record.get('last') if isinstance(record.get('last'), dict) else {}
    identity = conf['identity']
    return {
        'on': conf['on'], 'switch': conf['switch'], 'policies': len(conf['rows']), 'enabled': len(rows),
        'identity': {'installed': identity['installed'], 'enabled': identity['enabled'],
                     'groups': sum(1 for r in identity['rows'].values() if r['kind'] == 'group'),
                     'users': sum(1 for r in identity['rows'].values() if r['kind'] == 'user')},
        'problem': why if conf['on'] else None, 'addresses': len(resolved['addresses']),
        # the DNS part: where the domain members most likely ask their domain controllers, not Unbound
        'dns': {'problem': dns_problem(root) if conf['on'] and identity['installed'] and identity['enabled'] else None},
        # the cut by server name: why it reads nothing, or why it sees no user's IPv4 connection
        'left_out': resolved['left_out'], 'sni': {'problem': (sni_problem(root) or nat_problem(root)) if conf['on'] else None,
                                                  'message': last.get('message') if isinstance(last.get('message'), list) else []},
    }


def main(argv):
    try:
        root = config_root()
        conf = read(root)
        resolved, why = now_of(conf, root)
        cuts = totals()
        out = {'on': conf['on'], 'problem': english(why) if why else '',
               'policies': {row['uuid']: {'addresses': resolved['per_policy'].get(row['uuid'], 0) if row['enabled'] and conf['on'] else 0,
                                          'cut': cuts.get(row['uuid'], 0)}
                            for row in conf['rows']}}
    except Exception as e:      # never fail the caller: the page
        out = {'on': False, 'problem': 'stopped: %s' % e, 'policies': {}}
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
