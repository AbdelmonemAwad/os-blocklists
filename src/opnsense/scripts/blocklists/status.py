#!/usr/local/bin/python3
#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-blocklists (https://github.com/AbdelmonemAwad/os-blocklists). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
#
"""
What the page shows, as one JSON object: each list this plugin owns with its entries and what its
rules blocked, the countries, the DNS block lists OPNsense's Unbound has, the cutting of open
connections and of JA4 fingerprints, ThreatFox's fetch and whether an abuse.ch Auth-Key is saved (never
the key), UT1's web categories - every one offered, what is chosen and applied, and why one is not
(categories.page()) - what the IPS drops holds (ids_list.page()), the web policies by user
(policies.page(): counts, never a user's name or address), and what os-xgs-npu does beside it where it is
installed.

    status.py

Read only.
"""

import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import categories                                                        # noqa: E402
import config_xml                                                        # noqa: E402
import cut                                                               # noqa: E402
import ids_list                                                          # noqa: E402
import ja4_cut                                                           # noqa: E402
import policies                                                          # noqa: E402
import safemode                                                          # noqa: E402

CONFIG = '/conf/config.xml'
PFCTL = '/sbin/pfctl'
RULES = '/tmp/rules.debug'          # the rules the last filter reload gave pf (filter.inc)
PREFIX = 'blocklists_'
# a "from inside" rule's line there, as OPNsense writes it: `block in log quick on igb1 inet from {any}
# to {<blocklists_feodo>} label "..." # Block Lists: blocklists_feodo from inside`
INSIDE = re.compile(r'# Block Lists: (' + PREFIX + r'\S+) from inside\s*$')
FEEDS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'feeds.json')
CUT_STATUS = '/var/db/os-blocklists/cut/status.json'
JA4_STATUS = '/var/db/os-blocklists/ja4/status.json'
THREATFOX_STATUS = '/var/db/os-blocklists/threatfox/status.json'     # threatfox.py's
PROJECT_CUT = '/usr/local/opnsense/scripts/xgs/lists_cut.py'
PROJECT_JA4 = '/usr/local/opnsense/scripts/xgs/ja4_cut.py'


def load(path, default):
    try:
        with open(path, encoding='utf-8') as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def tables():
    """Every pf table's entries and counters, from `pfctl -vvs Tables`."""
    try:
        text = subprocess.run([PFCTL, '-vvs', 'Tables'], capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    out, name = {}, None
    for line in text.splitlines():
        head = re.match(r'^[-a-zA-Z]{7}\s+(\S+)', line)
        if head:
            name = head.group(1)
            out[name] = {}
            continue
        if name is None:
            continue
        found = re.match(r'^\s+Addresses:\s+(\d+)', line)
        if found:
            out[name]['entries'] = int(found.group(1))
        found = re.match(r'^\s+(In|Out)/Block:\s+\[ Packets: (\d+)\s+Bytes: (\d+)', line)
        if found:
            out[name][found.group(1).lower() + '_blocked'] = int(found.group(2))
    return out


def inside_rules(path=None):
    """The lists whose "from inside" rule pf was given at the last filter reload, by its description,
    as os-netreport reads it: the rules hook registers one only for a command-and-control list while
    outbound is blocked, and only where an interface counts as inside (plugins.inc.d/blocklists.inc).
    A line written commented out - a rule OPNsense could not place - is not one. Empty when the file
    cannot be read."""
    names = set()
    try:
        with open(path or RULES, encoding='utf-8', errors='replace') as handle:
            for line in handle:
                if line.lstrip().startswith('#'):
                    continue
                found = INSIDE.search(line)
                if found:
                    names.add(found.group(1))
    except OSError:
        pass
    return names


def main():
    try:
        root = config_xml.root(CONFIG)
    except (OSError, ET.ParseError):
        print(json.dumps({'error': 'config.xml could not be read'}))
        return
    general = root.find('OPNsense/BlockLists/general')
    enabled = general is None or (general.findtext('enabled') or '1') == '1'
    feeds = load(FEEDS, {})
    pf = tables()
    # the aliases this plugin makes, as cut.py, apply.php and the rules hook count them: one of the
    # owner's by another blocklists_ name is not shown as one of its lists
    mine = cut.owned(FEEDS)
    inside = inside_rules()
    lists = []
    for alias in root.findall('OPNsense/Firewall/Alias/aliases/alias'):
        name = alias.findtext('name') or ''
        if name not in mine:
            continue
        feed = feeds.get(name[len(PREFIX):], {})
        counters = pf.get(name, {})
        lists.append({
            'name': name, 'id': name[len(PREFIX):],
            'description': alias.findtext('description') or '',
            'type': alias.findtext('type') or '', 'proto': alias.findtext('proto') or '',
            'enabled': (alias.findtext('enabled') or '1') == '1',
            'source': feed.get('url') or (alias.findtext('content') or '').replace('\n', ', '),
            'what': feed.get('what', ''), 'terms': feed.get('terms', ''),
            'loaded': name in pf, 'entries': counters.get('entries'),
            'in_blocked': counters.get('in_blocked'), 'out_blocked': counters.get('out_blocked'),
            # its "Blocked in" counts the packets of devices inside too: they are blocked coming in
            'inside': name in inside,
        })

    unbound = root.find('OPNsense/unboundplus')
    dns = {'enabled': unbound is not None and (unbound.findtext('general/enabled') or '0') == '1', 'lists': []}
    if unbound is not None:
        for item in unbound.findall('dnsbl/blocklist'):
            dns['lists'].append({
                'enabled': (item.findtext('enabled') or '0') == '1',
                'types': [t for t in (item.findtext('type') or '').split(',') if t],
                'urls': len([u for u in (item.findtext('lists') or '').split(',') if u]),
                'description': item.findtext('description') or '',
            })

    # ThreatFox (2026-11-17): whether it is chosen, whether an abuse.ch Auth-Key is saved - never the
    # key, which the page is not given (the field says saved or not set) - and threatfox.py's last line
    fetched = load(THREATFOX_STATUS, {})
    threatfox = {
        'chosen': 'threatfox' in ((general.findtext('feeds') if general is not None else '') or '').split(','),
        'key': bool(((general.findtext('threatfox_key') if general is not None else '') or '').strip()),
        'message': (fetched.get('said') or str(fetched.get('message') or '')) if isinstance(fetched, dict) else '',
    }

    # UT1's web categories (2026-11-19): the Web categories tab's rows and line
    try:
        web = categories.page(categories.settings(CONFIG))
    except Exception as e:      # the rest of the page is read all the same
        web = {'error': 'the web categories could not be read: %s' % e, 'rows': []}

    # what the IPS drops (ff-10, 2026-11-19): the IPS drops tab's line
    try:
        ids = ids_list.page()
    except Exception as e:      # the rest of the page is read all the same
        ids = {'error': 'what the IPS drops could not be read: %s' % e}

    # the web policies by user: the Web policies tab's lines
    try:
        users = policies.page(root)
    except Exception as e:      # the rest of the page is read all the same
        users = {'error': 'the web policies could not be read: %s' % e}

    listed, problem, bad, _ = ja4_cut.settings()
    project_ja4 = [f for f in re.split(r'[\s,]+', root.findtext('OPNsense/XGS/general/cut_ja4') or '') if f]
    project_lists = [u for u in (root.findtext('OPNsense/XGS/general/cut_lists') or '').split(',') if u.strip()]

    print(json.dumps({
        'enabled': enabled,
        # why nothing the lists hold is blocked, where the self-check has the block rules switched off
        'rules': categories.SAFE_MODE if enabled and safemode.held('rules') else '',
        'direction': (general.findtext('direction') if general is not None else None) or 'both',
        'lists': lists,
        'feeds': feeds,
        'countries': [c for c in ((general.findtext('countries') if general is not None else '') or '').split(',') if c],
        'geoip_source': bool(root.findtext('OPNsense/Firewall/Alias/geoip/url')),
        'dns': dns,
        'cut': {'on': general is not None and (general.findtext('cut') or '0') == '1',
                'last': load(CUT_STATUS, {})},
        'ja4': {'listed': listed, 'not_read': bad, 'problem': problem, 'last': load(JA4_STATUS, {})},
        'threatfox': threatfox,
        'categories': web,
        'ids': ids,
        'policies': users,
        'project': {'installed': os.path.exists(PROJECT_CUT) or os.path.exists(PROJECT_JA4),
                    'lists_watched': len(project_lists), 'ja4_listed': len(project_ja4)},
    }))


if __name__ == '__main__':
    main()
