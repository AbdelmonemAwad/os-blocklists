#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
"""The self-check and its safe mode (selfcheck.py, safemode.py, selfcheck_unbound.py; 2026-12-01), with
OPNsense, pf, ifconfig, Suricata's log, PHP and the system log stood in for. No OPNsense, no root:

    python3 tools/test-selfcheck.py

The switch: a part with a failed check of its own off, the time it went off kept while it stays off, back
on at the first run in which its checks pass, a check of no part never switching anything; a check that
stops is failed; the record written before the change is made, each change made once, an error line for
each failed check of a part (the problem reporter's), a warning for one of no part. The readers: the IPS
drops' settings off with the self-check's text, and their minute's watcher seeing the record change; the
web categories' runs and page; the Unbound handler giving nothing, and loading where OPNsense's base class
is gone. selfcheck_unbound.py against a stand-in of OPNsense's blocklist package: passing as 26.7.10 is,
failing where its merge asks for more. Each check against what it reads: OPNsense's IDS model and
Suricata template, the blocked alerts of eve.json, ifconfig's addresses and pf's states as the IPS drops'
guard reads them, pf's tables, selfcheck.php's answer. And where the hooks, the installers, configd and
the removal start, run and take it. The rules hook's side and selfcheck.php's are tools/test-selfcheck.php's.
Documentation addresses throughout.
"""
import importlib
import importlib.util
import io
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
SCRIPTS = os.path.join(SRC, 'opnsense', 'scripts', 'blocklists')
HANDLER = os.path.join(SRC, 'opnsense', 'scripts', 'unbound', 'blocklists', 'blocklists_ut1.py')
sys.path.insert(0, SCRIPTS)
if importlib.util.find_spec('fcntl') is None:     # Windows: a lock that always takes
    sys.modules['fcntl'] = types.ModuleType('fcntl')
    sys.modules['fcntl'].LOCK_EX, sys.modules['fcntl'].LOCK_NB, sys.modules['fcntl'].LOCK_UN = 2, 4, 8
    sys.modules['fcntl'].flock = lambda *args: None
if importlib.util.find_spec('syslog') is None:    # Windows: the levels only; nothing is logged here
    sys.modules['syslog'] = types.ModuleType('syslog')
    sys.modules['syslog'].LOG_ERR, sys.modules['syslog'].LOG_WARNING, sys.modules['syslog'].LOG_NOTICE = 3, 4, 5
    sys.modules['syslog'].syslog = lambda *args: None
import categories       # noqa: E402
import ids_list         # noqa: E402
import safemode         # noqa: E402
import selfcheck        # noqa: E402
import selfcheck_unbound    # noqa: E402

FAILED = []
CHECKS = [0]
RECORD_PATH = '/var/db/os-blocklists/selfcheck.json'


def check(ok, what):
    CHECKS[0] += 1
    if not ok:
        FAILED.append(what)
        print('FAIL ' + what)


def write(path, text):
    with open(path, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(text)


def put_record(off, mtime=None):
    write(safemode.RECORD, json.dumps({'run': 1, 'off': off}))
    if mtime is not None:
        os.utime(safemode.RECORD, (mtime, mtime))


# As FreeBSD's ifconfig -a writes them (test-ids.py's): a WAN, a LAN with an IPv6 /64 and a CARP address,
# a public DMZ, a tunnel, the loopback
IFCONFIG = '''igb0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 203.0.113.1 netmask 0xffffff00 broadcast 203.0.113.255
\tinet6 fe80::a%igb0 prefixlen 64 scopeid 0x1
igb1: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255
\tinet6 2001:db8:1::1 prefixlen 64
\tinet 192.168.1.250 netmask 0xffffffff vhid 1
igb2: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 192.0.2.1 netmask 0xffffff80 broadcast 192.0.2.127
ovpns1: flags=1008051<UP,POINTOPOINT,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 10.0.0.1 --> 10.0.0.2 netmask 0xffffff00
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
'''
# pf's states as pfctl -ss -vv writes them (test-ids.py's)
STATES = '''all tcp 203.0.113.1:8443 <- 198.51.100.200:51234       ESTABLISHED:ESTABLISHED
   age 00:05:00, expires in 24:00:00, 30:20 pkts, 3000:2000 bytes, rule 5
   id: 00000000000000a3 creatorid: 12345678
all tcp 192.0.2.10:443 <- 198.51.100.7:44321       ESTABLISHED:ESTABLISHED
   age 00:00:10, expires in 24:00:00, 3:2 pkts, 300:200 bytes, rule 5
   id: 00000000000000a1 creatorid: 12345678
all tcp 192.0.2.11:443 <- 198.51.100.99:44322       ESTABLISHED:ESTABLISHED
   age 00:00:10, expires in 24:00:00, 3:2 pkts, 300:200 bytes, rule 5
   id: 00000000000000a2 creatorid: 12345678
'''
# OPNsense 26.7.10's IDS model, the part ids_list.py reads (models/OPNsense/IDS/IDS.xml)
IDS_XML = '''<model>
    <mount>//OPNsense/IDS</mount>
    <version>1.1.2</version>
    <items>
        <general>
            <enabled type="BooleanField"><Default>0</Default><Required>Y</Required></enabled>
            <mode type="OptionField">
                <Required>Y</Required>
                <Default>pcap</Default>
                <OptionValues>
                    <pcap>PCAP live mode (IDS)</pcap>
                    <netmap>Netmap (IPS)</netmap>
                    <divert>Divert (IPS)</divert>
                </OptionValues>
            </mode>
        </general>
    </items>
</model>
'''
# OPNsense 26.7.10's Suricata template, the lines ids_eve() reads (templates/OPNsense/IDS/suricata.yaml)
SURICATA = '''default-log-dir: /var/log/suricata/

stats:
  enabled: yes
  interval: 300

outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      pcap-file: false
'''


def alert(src, action='blocked', field='src_ip'):
    """One alert line as Suricata writes it to eve.json (test-ids.py's form)."""
    line = {'timestamp': '2026-12-01T12:00:00.000000+0000', 'flow_id': 1234567890, 'in_iface': 'igb0',
            'event_type': 'alert', field: src, 'src_port': 44321, 'dest_ip': '192.0.2.10', 'dest_port': 443,
            'proto': 'TCP', 'app_proto': 'http',
            'flow': {'pkts_toserver': 4, 'pkts_toclient': 3, 'start': '2026-12-01T11:59:59.000000+0000'},
            'alert': {'action': action, 'gid': 1, 'signature_id': 1000001, 'rev': 1, 'signature': 'LOCAL test drop',
                      'category': 'Attempted Administrator Privilege Gain', 'severity': 1}}
    return json.dumps(line, separators=(',', ':')) + '\n'


# A stand-in for OPNsense's blocklists package as core 26.7.10 has it (src/opnsense/scripts/unbound/
# blocklists/__init__.py, BSD-2-Clause, Copyright (c) Deciso B.V.): BaseBlocklistHandler's constructor and
# defaults, and BlocklistParser's _register_handlers(), _get_policies() and _get_blocklists(), condensed -
# the merge the handler is given to. POLICY_KEY and UNPACK let a test make it ask for more.
FAKE_PACKAGE = '''
import os
import re
import uuid
from ipaddress import ip_network
{base}

class BlocklistParser:
    def __init__(self):
        self.handlers = list()

    def _register_handlers(self):
        pass

    def _get_policies(self, add_handler=False):
        policies = {{}}
        for hidx, handler in enumerate(self.handlers):
            for policy in handler.get_policies():
                policies[policy['id']] = policy.copy(){policy_key}
                if policy['source_nets']:
                    prio = max([ip_network(src).num_addresses for src in policy['source_nets']])
                else:
                    prio = ip_network('0::0/0').num_addresses
                policies[policy['id']]['prio'] = prio
                policies[policy['id']]['hidx'] = hidx
        return dict(sorted(policies.items(), key=lambda x: (x[1]['prio'], x[1]['hidx'])))

    def _get_blocklists(self):
        blocklists = {{}}
        for handler in self.handlers:
            for {unpack} in handler.blocklists_iter():
                if domain not in blocklists:
                    blocklists[domain] = {{}}
                if policy not in blocklists[domain]:
                    blocklists[domain][policy] = []
                blocklists[domain][policy].append(cnf)
        return blocklists
'''
FAKE_BASE = '''

class BaseBlocklistHandler:
    def __init__(self, config=None):
        self.config = config
        self.cnf = None
        self.cnf_indexed = None
        self.priority = 0
        self._compat_id = str(uuid.uuid4())
        self.cur_bl_location = '/var/unbound/data/dnsbl.json'
        self.domain_pattern = re.compile(
            r'^(\\*\\.){,1}(([\\da-zA-Z_])([_\\w-]{,62})\\.){,127}(([\\da-zA-Z])[_\\w-]{,61})'
            r'?([\\da-zA-Z]\\.((xn\\-\\-[a-zA-Z\\d]+)|([a-zA-Z\\d]{2,})))$'
        )
        self._load_config()

    def get_policies(self):
        return []

    def blocklists_iter(self):
        return iter(())

    def _load_config(self):
        pass
'''


def package(tmp, name, base=True, policy_key='', unpack='domain, policy, cnf'):
    """A stand-in package folder holding blocklists/ - the package and the plugin's handler beside it."""
    folder = os.path.join(tmp, name)
    os.makedirs(os.path.join(folder, 'blocklists'), exist_ok=True)
    write(os.path.join(folder, 'blocklists', '__init__.py'),
          FAKE_PACKAGE.format(base=FAKE_BASE if base else '', policy_key=policy_key, unpack=unpack))
    shutil.copy(HANDLER, os.path.join(folder, 'blocklists', 'blocklists_ut1.py'))
    return folder


def forget_package():
    for name in list(sys.modules):
        if name == 'blocklists' or name.startswith('blocklists.'):
            del sys.modules[name]


def probe(folder):
    """selfcheck_unbound.probe() in this process, as a fresh import of the stand-in package each time."""
    forget_package()
    before = list(sys.path)
    try:
        return selfcheck_unbound.probe(folder)
    finally:
        sys.path[:] = before
        forget_package()


class Done:
    def __init__(self, stdout='', returncode=0):
        self.stdout, self.returncode, self.stderr = stdout, returncode, ''


def test_safemode(tmp):
    check(safemode.off('rules') is None and safemode.record() == {}, 'safemode: no record - nothing off')
    write(safemode.RECORD, '{not json')
    check(safemode.off('rules') is None and safemode.record() == {}, 'safemode: a record not read - nothing off')
    write(safemode.RECORD, '["off"]')
    check(safemode.off('rules') is None, 'safemode: a record that is not an object - nothing off')
    put_record({'ids': {'since': 5, 'checks': ['ids-states']}, 'rules': 'yes'}, mtime=1000)
    check(safemode.off('ids') == {'since': 5, 'checks': ['ids-states']}, 'safemode: a part off, with its record')
    check(safemode.off('rules') is None, 'safemode: a part named but not as selfcheck.py writes one - not off')
    check(safemode.off('categories') is None, 'safemode: a part not named - on')
    check(safemode.since() == 1000, 'safemode: since() is the record\'s time')
    os.unlink(safemode.RECORD)
    check(safemode.since() is None, 'safemode: since() of no record - None')


def test_decide():
    ok = lambda cid, part: {'id': cid, 'part': part, 'ok': True, 'reason': ''}          # noqa: E731
    bad = lambda cid, part: {'id': cid, 'part': part, 'ok': False, 'reason': 'x'}       # noqa: E731
    first = [ok('rules-api', 'rules'), bad('rules-render', 'rules'), ok('ids-states', 'ids'), bad('files', None)]
    off, entered, left = selfcheck.decide({}, first, 100, '26.7.10')
    check(off == {'rules': {'since': 100, 'checks': ['rules-render'], 'opnsense': '26.7.10'}},
          'decide: the part of the failed check off, by that check, on that version: %r' % (off,))
    check(entered == ['rules'] and left == [], 'decide: the part just switched off is entered')
    off2, entered, left = selfcheck.decide(off, first + [bad('rules-api', 'rules')], 200, '26.7.11')
    check(off2['rules']['since'] == 100 and off2['rules']['opnsense'] == '26.7.10'
          and off2['rules']['checks'] == ['rules-render', 'rules-api'],
          'decide: still off - since and the version it went off on kept, the checks failing now named')
    check(entered == [] and left == [], 'decide: still off - nothing entered or left')
    off3, entered, left = selfcheck.decide(off2, [ok('rules-api', 'rules'), ok('rules-render', 'rules')], 300, '26.7.11')
    check(off3 == {} and left == ['rules'], 'decide: every check of its own passing - back on')
    off4, entered, left = selfcheck.decide({}, [bad('files', None), bad('services', None)], 400, '')
    check(off4 == {} and entered == [], 'decide: checks of no part switch nothing off')
    off5, entered, left = selfcheck.decide({'gone': {'since': 1}}, [], 500, '')
    check(off5 == {} and left == [], 'decide: a part not of this version in the record is neither kept nor left')
    off6, _, _ = selfcheck.decide({'ids': 'bad'}, [bad('ids-states', 'ids')], 600, '26.7.10')
    check(off6['ids']['since'] == 600, 'decide: a record of a part not as written - taken as new')


STUBBED = ('switch', 'log', 'version', 'plugin_version', 'from_php', 'residue')


def test_selfcheck(tmp):
    kept = {name: getattr(selfcheck, name) for name in STUBBED}
    checks = list(selfcheck.CHECKS)
    try:
        stubbed_selfcheck(tmp)
    finally:
        for name, value in kept.items():
            setattr(selfcheck, name, value)
        selfcheck.CHECKS[:] = checks


def stubbed_selfcheck(tmp):
    calls, lines = [], []
    selfcheck.switch = lambda part, now_off: calls.append((part, now_off))
    selfcheck.log = lambda priority, message: lines.append((priority, message))
    selfcheck.version = lambda path: '26.7.10'
    selfcheck.plugin_version = lambda: '1.0.5'
    php = [{'id': 'rules-api', 'part': 'rules', 'ok': True, 'reason': ''},
           {'id': 'rules-render', 'part': 'rules', 'ok': True, 'reason': ''},
           {'id': 'model', 'part': None, 'ok': True, 'reason': ''}]
    selfcheck.from_php = lambda: [dict(r) for r in php]
    left_over = set()
    selfcheck.residue = lambda part: part in left_over
    state = {'states': 'pfctl -ss -vv: 3 states not read', 'files': 'not there: /usr/local/sbin/configctl'}

    def stops():
        raise ValueError('a stand-in that stops')
    selfcheck.CHECKS[:] = [('ids-states', 'ids', lambda: state['states']), ('files', None, lambda: state['files']),
                           ('unbound-handler', 'categories', stops)]
    rec = selfcheck.selfcheck('update', now=1000)
    saved = safemode.record()
    check(saved.get('after') == 'update' and saved.get('run') == 1000 and saved.get('opnsense') == '26.7.10'
          and saved.get('plugin') == '1.0.5', 'selfcheck: the record says when, after what, on which versions')
    check(sorted(saved.get('off', {})) == ['categories', 'ids'], 'selfcheck: the parts with a failed check off: %r'
          % (sorted(saved.get('off', {})),))
    stopped = [c for c in saved['checks'] if c['id'] == 'unbound-handler'][0]
    check(not stopped['ok'] and 'a stand-in that stops' in stopped['reason'], 'selfcheck: a check that stops is failed, its error the reason')
    check(len(saved['checks']) == 6, 'selfcheck: selfcheck.php\'s checks and its own in the record')
    check(calls == [('ids', True), ('categories', True)], 'selfcheck: each part switched off now, once: %r' % (calls,))
    check(rec['entered'] == ['ids', 'categories'] and rec['left'] == [], 'selfcheck: its answer names what it switched off')
    errors = [m for p, m in lines if p == selfcheck.syslog.LOG_ERR]
    check(len(errors) == 2 and all('switched off' in m for m in errors)
          and any(m.startswith('what the IPS drops switched off: ids-states failed: ') for m in errors),
          'selfcheck: an error line for each failed check of a part, for the problem reporter: %r' % (errors,))
    check([m for p, m in lines if p == selfcheck.syslog.LOG_WARNING] == ['files failed: not there: /usr/local/sbin/configctl'],
          'selfcheck: a failed check of no part a warning, not an error')
    # the next run, still failing: nothing switched again, since kept, the errors logged again
    calls.clear()
    lines.clear()
    selfcheck.selfcheck('boot', now=2000)
    check(calls == [] and safemode.off('ids')['since'] == 1000, 'selfcheck: still failing - nothing switched again, since kept')
    check(len([m for p, m in lines if p == selfcheck.syslog.LOG_ERR]) == 2, 'selfcheck: still failing - its error lines again')
    # still off, and something of it left (a filter reload or a rebuild that did not take): switched off again
    calls.clear()
    left_over.add('categories')
    selfcheck.selfcheck('boot', now=2500)
    check(calls == [('categories', True)], 'selfcheck: still off with something of it left - switched off again: %r' % (calls,))
    check(safemode.off('categories')['since'] == 1000, 'selfcheck: switched off again - since kept')
    left_over.clear()
    # mended: back on, said
    calls.clear()
    lines.clear()
    state.update(states='', files='')
    selfcheck.CHECKS[:] = [('ids-states', 'ids', lambda: state['states']), ('files', None, lambda: state['files']),
                           ('unbound-handler', 'categories', lambda: '')]
    rec = selfcheck.selfcheck('install', now=3000)
    check(safemode.record().get('off') == {} and rec['left'] == ['ids', 'categories'],
          'selfcheck: every check passing - every part back on')
    check(calls == [('ids', False), ('categories', False)], 'selfcheck: each part switched on now, once: %r' % (calls,))
    check(not [m for p, m in lines if p == selfcheck.syslog.LOG_ERR]
          and len([m for p, m in lines if 'switched on again' in m]) == 2, 'selfcheck: back on - no error, said once a part')
    # the record is written before a part is switched: what the switch makes happen reads it
    seen = []
    selfcheck.switch = lambda part, now_off: seen.append(safemode.off(part) is not None)
    selfcheck.CHECKS[:] = [('ids-states', 'ids', lambda: 'broken')]
    selfcheck.selfcheck('manual', now=4000)
    check(seen == [True], 'selfcheck: the record written before the switch, which reads it')
    out = io.StringIO()
    with redirect_stdout(out):
        selfcheck.main(['--status'])
    check(json.loads(out.getvalue()).get('run') == 4000, 'selfcheck --status: the last record, as it is')


def test_readers(tmp):
    config = os.path.join(tmp, 'config.xml')
    write(config, '<opnsense><OPNsense><BlockLists><general><enabled>1</enabled><ids>1</ids></general></BlockLists>'
                  '<IDS><general><enabled>1</enabled><mode>netmap</mode></general></IDS></OPNsense></opnsense>')
    if os.path.exists(safemode.RECORD):
        os.unlink(safemode.RECORD)
    conf = ids_list.settings(config)
    check(conf['on'] and conf['problem'] is None, 'ids_list: on, in IPS mode, no safe mode - on')
    put_record({'ids': {'since': 1, 'checks': ['ids-addresses']}}, mtime=1000)
    conf = ids_list.settings(config)
    check(not conf['on'] and conf['problem'] == categories.SAFE_MODE, 'ids_list: switched off by the self-check - off, and why')
    put_record({'rules': {'since': 1, 'checks': ['rules-render']}}, mtime=1000)
    check(ids_list.settings(config)['on'], 'ids_list: another part off - on')

    # the minute's watcher reads the record again when it changes, not only config.xml
    class Guard:
        def configure(self, root):
            pass

        def refresh(self, now, age):
            pass
    ids_list.CONFIG = config
    ids_list.STATE = os.path.join(tmp, 'ids-state.json')
    if os.path.exists(safemode.RECORD):
        os.unlink(safemode.RECORD)
    w = ids_list.Watch(guard=Guard())
    w.reload(time.time())
    check(w.conf['on'], 'ids_list watcher: on')
    put_record({'ids': {'since': 1, 'checks': ['ids-states']}}, mtime=2000)
    w.reload(time.time())
    check(not w.conf['on'] and w.conf['problem'] == categories.SAFE_MODE, 'ids_list watcher: the record changed - off within a reading')

    # the web categories: nothing run, the page says why
    categories.STATE_DIR = os.path.join(tmp, 'categories-none')
    out = io.StringIO()
    put_record({'categories': {'since': 1, 'checks': ['unbound-handler']}}, mtime=3000)
    with redirect_stdout(out):
        rc = categories.main(['--apply'])
    check(rc == 0 and json.loads(out.getvalue()) == {'message': categories.english([categories.SAFE_MODE])}
          and not os.path.exists(categories.STATE_DIR), 'categories.py: switched off - nothing fetched or made, and said')
    out = io.StringIO()
    with redirect_stdout(out):
        categories.main(['--installed'])
    check('switched off by the self-check' in out.getvalue(), 'categories.py --installed: switched off - no rebuild, and said')
    categories.LOCK = os.path.join(tmp, 'categories-lock')
    categories.ACTIVE = os.path.join(tmp, 'categories-active.json')
    page = categories.page({}, entries={}, status={'message': [categories.T('unchanged at %s', 'now')]})
    check(page['message'] == [categories.SAFE_MODE], 'categories page: switched off - its line says so')
    os.unlink(safemode.RECORD)
    page = categories.page({}, entries={}, status={'message': [categories.T('unchanged at %s', 'now')]})
    check(page['message'] == [categories.T('unchanged at %s', 'now')], 'categories page: on - its last run\'s line')


def test_handler(tmp):
    """The Unbound handler: nothing given while switched off; loaded where OPNsense's base is gone."""
    folder = package(tmp, 'pkg-handler')
    forget_package()
    sys.path.insert(0, folder)
    try:
        ut1 = importlib.import_module('blocklists.blocklists_ut1')
    finally:
        sys.path.remove(folder)
    data = os.path.join(tmp, 'handler-data')
    os.makedirs(data, exist_ok=True)
    write(os.path.join(data, 'news.domains'), 'example.org\nexample.net\n')
    ut1.ACTIVE = os.path.join(data, 'unbound.json')
    ut1.DATA = data
    ut1.SAFEMODE = safemode.RECORD
    ut1.log = lambda priority, message: None
    write(ut1.ACTIVE, json.dumps({'categories': {'news': 'news'}, 'exceptions': []}))
    if os.path.exists(safemode.RECORD):
        os.unlink(safemode.RECORD)
    h = ut1.UT1BlocklistHandler()
    check(len(h.get_policies()) == 1 and len(list(h.blocklists_iter())) == 2, 'handler: on - its policy and names')
    put_record({'categories': {'since': 1, 'checks': ['unbound-handler']}})
    h = ut1.UT1BlocklistHandler()
    check(h.get_policies() == [] and list(h.blocklists_iter()) == [], 'handler: switched off by the self-check - nothing given')
    put_record({'ids': {'since': 1, 'checks': ['ids-states']}})
    h = ut1.UT1BlocklistHandler()
    check(len(h.get_policies()) == 1, 'handler: another part off - its policy as before')
    write(safemode.RECORD, '{broken')
    check(len(ut1.UT1BlocklistHandler().get_policies()) == 1, 'handler: a record not read - its policy as before')
    os.unlink(safemode.RECORD)
    forget_package()

    folder = package(tmp, 'pkg-nobase', base=False)
    sys.path.insert(0, folder)
    try:
        ut1 = importlib.import_module('blocklists.blocklists_ut1')
        loaded = True
    except Exception as e:
        loaded, ut1 = e, None
    finally:
        sys.path.remove(folder)
        forget_package()
    check(loaded is True and ut1.BaseBlocklistHandler is object,
          'handler: OPNsense\'s base class gone - the module loads all the same, no error stopping OPNsense\'s update '
          '(%r)' % (loaded,))
    check(ut1 is not None and ut1.UT1BlocklistHandler.__mro__[1] is object,
          'handler: ... and its class is no handler OPNsense takes')


def test_unbound_probe(tmp):
    check(probe(package(tmp, 'pkg-26.7.10')) == '', 'selfcheck_unbound: OPNsense\'s merge as 26.7.10 has it - taken')
    why = probe(package(tmp, 'pkg-key', policy_key="\n                policy['priority']"))
    check("merge stopped on the handler: KeyError" in why,
          'selfcheck_unbound: a merge that asks a policy for more than the handler gives - failed: %r' % (why,))
    why = probe(package(tmp, 'pkg-unpack', unpack='domain, cnf'))
    check("merge stopped on the handler: ValueError" in why,
          'selfcheck_unbound: a merge that takes the names otherwise - failed: %r' % (why,))
    why = probe(package(tmp, 'pkg-nobase', base=False))
    check('not a BaseBlocklistHandler' in why or 'not loaded' in why,
          'selfcheck_unbound: OPNsense\'s base class gone - failed: %r' % (why,))
    why = probe(os.path.join(tmp, 'nowhere'))
    check('not loaded' in why, 'selfcheck_unbound: no OPNsense package - failed: %r' % (why,))
    # the safe mode is not read by the probe: it looks at what the handler would give
    put_record({'categories': {'since': 1, 'checks': ['unbound-handler']}})
    check(probe(package(tmp, 'pkg-safe')) == '', 'selfcheck_unbound: the handler switched off - looked at all the same')
    os.unlink(safemode.RECORD)
    if os.name == 'posix':
        # as selfcheck.py runs it: a process of its own, isolated (-I), its answer one JSON object
        r = subprocess.run([sys.executable, '-I', os.path.join(SCRIPTS, 'selfcheck_unbound.py'), package(tmp, 'pkg-run')],
                           capture_output=True, text=True, timeout=60)
        check(json.loads(r.stdout or '{}') == {'reason': ''}, 'selfcheck_unbound.py run: {"reason": ""}: %r %r' % (r.stdout, r.stderr[-300:]))


def test_checks(tmp):
    # ids-model
    selfcheck.IDS_MODEL = os.path.join(tmp, 'IDS.xml')
    write(selfcheck.IDS_MODEL, IDS_XML)
    check(selfcheck.ids_model() == '', 'ids-model: OPNsense 26.7.10\'s IDS model - passes')
    write(selfcheck.IDS_MODEL, IDS_XML.replace('<divert>Divert (IPS)</divert>', ''))
    check('general/mode offers no divert' in selfcheck.ids_model(), 'ids-model: an IPS mode gone - failed')
    write(selfcheck.IDS_MODEL, IDS_XML.replace('//OPNsense/IDS', '//OPNsense/Suricata'))
    check('no longer at OPNsense/IDS' in selfcheck.ids_model(), 'ids-model: its settings elsewhere - failed')
    os.unlink(selfcheck.IDS_MODEL)
    check('not read' in selfcheck.ids_model(), 'ids-model: no model - failed')
    # ids-eve
    selfcheck.SURICATA = os.path.join(tmp, 'suricata.yaml')
    write(selfcheck.SURICATA, SURICATA)
    check(selfcheck.ids_eve() == '', 'ids-eve: OPNsense 26.7.10\'s template - passes')
    write(selfcheck.SURICATA, SURICATA.replace('filename: eve.json', 'filename: alerts.json'))
    check('its eve log is no longer eve.json' in selfcheck.ids_eve(), 'ids-eve: another file - failed')
    write(selfcheck.SURICATA, SURICATA.replace('/var/log/suricata/', '/var/log/ids/'))
    check('its log folder is no longer /var/log/suricata' in selfcheck.ids_eve(), 'ids-eve: another folder - failed')
    # ids-eve-format
    ids_list.EVE = os.path.join(tmp, 'eve.json')
    check(selfcheck.ids_eve_format() == '', 'ids-eve-format: no log - nothing to look at')
    flow = json.dumps({'event_type': 'flow', 'src_ip': '198.51.100.98', 'proto': 'TCP'}) + '\n'
    write(ids_list.EVE, flow + alert('198.51.100.7') + alert('198.51.100.8', action='allowed') + alert('198.51.100.9'))
    check(selfcheck.ids_eve_format() == '', 'ids-eve-format: blocked alerts as Suricata 8 writes them - read')
    write(ids_list.EVE, flow + alert('198.51.100.7', field='source_ip') + alert('198.51.100.9'))
    check(selfcheck.ids_eve_format().startswith('1 of the 2 blocked alerts'),
          'ids-eve-format: an alert\'s source under another name - failed: %r' % (selfcheck.ids_eve_format(),))
    write(ids_list.EVE, alert('198.51.100.7')[:60])
    check(selfcheck.ids_eve_format() == '', 'ids-eve-format: a last line not ended - not looked at')
    # ids-addresses
    ids_list.ifconfig_text = lambda: IFCONFIG
    check(selfcheck.ids_addresses() == '', 'ids-addresses: FreeBSD\'s ifconfig - every address understood')
    ids_list.ifconfig_text = lambda: IFCONFIG.replace('inet 192.0.2.1 netmask 0xffffff80', 'inet 192.0.2.1/25')
    why = selfcheck.ids_addresses()
    check(why == '1 of the 8 address lines of ifconfig not understood' and '192.0.2.1' not in why,
          'ids-addresses: an address written another way - failed, no address in the reason: %r' % (why,))
    ids_list.ifconfig_text = lambda: None
    check(selfcheck.ids_addresses() == 'ifconfig could not be run', 'ids-addresses: no ifconfig - failed')
    ids_list.ifconfig_text = lambda: 'lo0: flags=8049<UP> mtu 16384\n'
    check(selfcheck.ids_addresses() == "no address in ifconfig's answer", 'ids-addresses: no address at all - failed')
    # ids-states
    selfcheck.pf_states_text = lambda limit=None: STATES
    check(selfcheck.ids_states() == '', 'ids-states: pfctl -ss -vv - every state read with its id and ends')
    selfcheck.pf_states_text = lambda limit=None: STATES.replace('   id: ', '   state-id: ')
    check('3 of 3 states' in selfcheck.ids_states(), 'ids-states: the id written otherwise - failed: %r' % (selfcheck.ids_states(),))
    selfcheck.pf_states_text = lambda limit=None: re.sub(r'(\d):(\d+)', r'\1.\2', STATES)
    check('no address and port read' in selfcheck.ids_states(), 'ids-states: the ends written otherwise - failed')
    selfcheck.pf_states_text = lambda limit=None: ''
    check(selfcheck.ids_states() == '', 'ids-states: no state - nothing to look at')
    selfcheck.pf_states_text = lambda limit=None: STATES + 'all tcp 192.0.2.12:443 <- 198.51.100.10:1 ESTABLISHED:ESTABLISHED\n'
    check(selfcheck.ids_states() == '', 'ids-states: a last state cut off before its id - not counted')
    selfcheck.pf_states_text = lambda limit=None: None
    check(selfcheck.ids_states() == 'pfctl could not be run', 'ids-states: no pfctl - failed')

    # selfcheck.php's answer
    answer = {'checks': [{'id': 'rules-api', 'part': 'rules', 'ok': True, 'reason': ''},
                         {'id': 'rules-render', 'part': 'rules', 'ok': False, 'reason': 'blocklists_x in: written without quick'}]}
    real_run = selfcheck.run
    selfcheck.run = lambda argv, timeout=60, **kw: Done(json.dumps(answer))
    got = {r['id']: r for r in selfcheck.from_php()}
    check(got['rules-api']['ok'] and not got['rules-render']['ok'] and got['rules-render']['reason'].endswith('without quick'),
          'from_php: selfcheck.php\'s checks taken as it gives them')
    check(not got['model']['ok'] and got['model']['part'] is None, 'from_php: a check missing from its answer - failed')
    selfcheck.run = lambda argv, timeout=60, **kw: Done('PHP Fatal error: something')
    got = selfcheck.from_php()
    check(len(got) == 3 and all(not r['ok'] and 'gave no answer' in r['reason'] for r in got)
          and [r['part'] for r in got] == ['rules', 'rules', None], 'from_php: no answer - its three checks failed')
    # unbound-handler
    selfcheck.run = lambda argv, timeout=60, **kw: Done('{"reason": "OPNsense\'s merge stopped on the handler: KeyError"}')
    check(selfcheck.unbound_handler().startswith("OPNsense's merge stopped"), 'unbound-handler: the probe\'s reason')
    selfcheck.run = lambda argv, timeout=60, **kw: Done('{"reason": ""}')
    check(selfcheck.unbound_handler() == '', 'unbound-handler: the probe passing')
    selfcheck.run = lambda argv, timeout=60, **kw: Done('Traceback')
    check('gave no answer' in selfcheck.unbound_handler(), 'unbound-handler: no answer - failed')

    # tables: a pf table for each alias of the plugin's switched on
    config = os.path.join(tmp, 'tables.xml')
    write(config, '<opnsense><OPNsense><BlockLists><general><enabled>1</enabled></general></BlockLists><Firewall><Alias>'
                  '<aliases><alias><name>blocklists_feodo</name><enabled>1</enabled></alias>'
                  '<alias><name>blocklists_spamhaus_drop</name><enabled>0</enabled></alias>'
                  '<alias><name>blocklists_mine</name><enabled>1</enabled></alias></aliases></Alias></Firewall></OPNsense></opnsense>')
    ids_list.CONFIG = config
    selfcheck.run = lambda argv, timeout=60, **kw: Done('blocklists_feodo\nbogons\n')
    check(selfcheck.tables() == '', 'tables: the plugin\'s alias switched on has its table; one off and one of the owner\'s not looked for')
    selfcheck.run = lambda argv, timeout=60, **kw: Done('bogons\n')
    check(selfcheck.tables() == 'no pf table for blocklists_feodo', 'tables: its table gone - a note')
    put_record({'rules': {'since': 1, 'checks': ['rules-render']}})
    check(selfcheck.tables() == '', 'tables: the rules switched off - not looked for')
    os.unlink(safemode.RECORD)
    selfcheck.run = real_run

    # residue: what is left of a part that is off
    selfcheck.RULES = os.path.join(tmp, 'rules.debug')
    write(selfcheck.RULES, '# [prio: 1]\n'
          '# block in quick on ##x## inet from {any} to {<blocklists_dead>} label "1" # Block Lists: blocklists_dead from inside\n'
          'pass in quick on igb1 inet from {any} to {any} label "2" # another plugin\n')
    check(not selfcheck.residue('rules'), "residue: only a commented-out rule of the plugin's - nothing left")
    with open(selfcheck.RULES, 'a') as fh:
        fh.write('block in quick inet from {<blocklists_feodo>} to {any} label "3" # Block Lists: blocklists_feodo in\n')
    check(selfcheck.residue('rules'), "residue: a rule of the plugin's still in what pf was given")
    os.unlink(selfcheck.RULES)
    check(not selfcheck.residue('rules'), 'residue: no rules.debug - nothing to tell')
    table_now, dnsbl_config = ids_list.table_now, categories.dnsbl_config
    ids_list.table_now = lambda: {'198.51.100.7'}
    check(selfcheck.residue('ids'), 'residue: an address left in blocklists_ids')
    ids_list.table_now = lambda: set()
    check(not selfcheck.residue('ids'), 'residue: blocklists_ids empty')
    categories.dnsbl_config = lambda path=None: {'general': {}, categories.POLICY: {'id': categories.POLICY}}
    check(selfcheck.residue('categories'), "residue: the plugin's policy still in Unbound's blocklist")
    categories.dnsbl_config = lambda path=None: None
    check(not selfcheck.residue('categories'), "residue: Unbound's blocklist not read - nothing to tell")
    ids_list.table_now, categories.dnsbl_config = table_now, dnsbl_config

    # files
    selfcheck.FILES = (os.path.join(tmp, 'IDS.xml.none'), config)
    check(selfcheck.files().startswith('not there: ') and 'IDS.xml.none' in selfcheck.files() and config not in selfcheck.files(),
          'files: one not there named')
    check({cid: part for cid, part, _f in selfcheck_checks()} == {
        'ids-model': 'ids', 'ids-eve': 'ids', 'ids-eve-format': 'ids', 'ids-addresses': 'ids', 'ids-states': 'ids',
        'unbound-handler': 'categories', 'files': None, 'services': None, 'tables': None, 'unbound-data': None},
        'the checks and the part each switches off: %r' % ({cid: part for cid, part, _f in selfcheck_checks()},))


def selfcheck_checks():
    """The checks selfcheck.py has, as it is shipped (test_selfcheck() replaced them in the module)."""
    spec = importlib.util.spec_from_file_location('selfcheck_shipped', os.path.join(SCRIPTS, 'selfcheck.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.CHECKS


def test_wiring():
    def text(*parts):
        with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
            return fh.read()
    start = text('src', 'etc', 'rc.syshook.d', 'start', '50-blocklists')
    update = text('src', 'etc', 'rc.syshook.d', 'update', '50-blocklists')
    check('/usr/sbin/daemon -f "${S}" --after boot --wait' in start and start.startswith('#!/bin/sh'),
          'start hook: the check detached at boot, waiting for installs to end')
    check('/usr/sbin/daemon -f "${S}" --after update --wait' in update and update.startswith('#!/bin/sh'),
          'update hook: the check detached after an update of OPNsense, waiting for it to end')
    install = text('install', 'install.sh')
    after = install.find('categories.py --installed || true')
    line = '/usr/sbin/daemon -f /usr/local/opnsense/scripts/blocklists/selfcheck.py --after install --wait'
    check(after != -1 and install.find(line) > after, 'install.sh: the check after the plugin\'s install, detached')
    check('chmod 755 /usr/local/etc/rc.syshook.d/start/50-blocklists /usr/local/etc/rc.syshook.d/update/50-blocklists' in install,
          'install.sh: the hooks made programs, as rc.syshook runs them')
    check(line in text('pkg', 'post-install.sh'), 'post-install.sh: the check after the package\'s install, detached')
    actions = text('src', 'opnsense', 'service', 'conf', 'actions.d', 'actions_blocklists.conf')
    check('[selfcheck]\ncommand:/usr/local/opnsense/scripts/blocklists/selfcheck.py\nparameters:\n' in actions,
          'configd: configctl blocklists selfcheck runs it, with no parameter')
    uninstall = text('install', 'uninstall.sh')
    for path in ('/usr/local/etc/rc.syshook.d/start/50-blocklists', '/usr/local/etc/rc.syshook.d/update/50-blocklists',
                 '/usr/local/opnsense/mvc/app/library/OPNsense/System/Status/BlockListsStatus.php'):
        check(path in uninstall, 'uninstall.sh: %s removed by its own path' % path)
    # every reader of the record reads the same file
    readers = {
        'safemode.py': text('src', 'opnsense', 'scripts', 'blocklists', 'safemode.py'),
        'blocklists.inc': text('src', 'etc', 'inc', 'plugins.inc.d', 'blocklists.inc'),
        'BlockListsStatus.php': text('src', 'opnsense', 'mvc', 'app', 'library', 'OPNsense', 'System', 'Status', 'BlockListsStatus.php'),
        'blocklists_ut1.py': text('src', 'opnsense', 'scripts', 'unbound', 'blocklists', 'blocklists_ut1.py'),
    }
    for name, body in readers.items():
        check(RECORD_PATH in body, '%s reads the record at %s' % (name, RECORD_PATH))
    workflow = text('.github', 'workflows', 'checks.yml')
    check('python3 tools/test-selfcheck.py' in workflow and 'php tools/test-selfcheck.php' in workflow,
          'checks.yml runs both self-check tests')


def main():
    tmp = tempfile.mkdtemp(prefix='blocklists-selfcheck-')
    shipped = safemode.RECORD
    try:
        safemode.RECORD = os.path.join(tmp, 'selfcheck.json')
        check(shipped == RECORD_PATH, 'safemode: the record is %s' % RECORD_PATH)
        test_safemode(tmp)
        test_decide()
        test_selfcheck(tmp)
        test_readers(tmp)
        test_handler(tmp)
        test_unbound_probe(tmp)
        test_checks(tmp)
        safemode.RECORD = shipped
        test_wiring()
    finally:
        safemode.RECORD = shipped
        shutil.rmtree(tmp, ignore_errors=True)
    print('%d of %d checks failed' % (len(FAILED), CHECKS[0]) if FAILED else '%d checks passed' % CHECKS[0])
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
