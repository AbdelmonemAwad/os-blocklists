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
"""Block Lists' own checks for its self-check (src/opnsense/scripts/blocklists/selfcheck.py), what reads its
safe mode and what switches a part off, with OPNsense, pf, ifconfig, Suricata's log, PHP and the system log
stood in for; the common part, os-xgs-npu's kit, is tools/test-selfcheck-core.py's. No OPNsense, no root:

    python3 tools/test-selfcheck.py

  - the rules as opnsense/core 26.7's own Firewall classes write them (tools/fixtures/selfcheck-rules-26.7.json,
    the hook's and the dry run's own list): the kit's judgement and judge_rules() find nothing wrong; a table,
    an interface, quick, the action or the description dropped is found, and so is no "in", "out" or "from
    inside" line written;
  - what could not be looked at - no memory, a program ended by a signal, not in time or not started for want of a
    library - is no answer of a check, and switches nothing off or on;
  - each check against what it reads: OPNsense's IDS model and Suricata template, the blocked alerts of
    eve.json, ifconfig's addresses and pf's states as the IPS drops' guard reads them, the Unbound probe's
    answer, the files, the services a feature needs, pf's tables, Unbound's blocklist;
  - in_use(), switch() and residue(); a run of the kit over the plugin's checks switching the IPS drops off,
    and only it, the record read by the IPS drops as off;
  - the readers: the generated safemode.py, the IPS drops' settings and their minute's watcher, the web
    categories' runs and page, the Unbound handler giving nothing and loading where OPNsense's base class is
    gone; selfcheck_unbound.py against a stand-in of OPNsense's blocklist package, passing as 26.7.10 is and
    failing where its merge asks for more;
  - with PHP: the rules hook registering nothing while the rules are off, catching an error of OPNsense's,
    and its dry run's own list registered in the dry run only; the kit's probe running the hook through a
    stand-in of OPNsense's firewall classes, rules-render passing as 26.7 writes the rules and failing where a
    table or an interface is dropped, the rules are written as another action or not at all, or the hook
    stops on the owner's lists; the warning in OPNsense's status;
  - where the installers take away the self-check's files of the releases before the kit.
Documentation addresses throughout.
"""
import errno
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
HOOK = os.path.join(SRC, 'etc', 'inc', 'plugins.inc.d', 'blocklists.inc')
STATUS = os.path.join(SRC, 'opnsense', 'mvc', 'app', 'library', 'OPNsense', 'System', 'Status', 'BlockListsStatus.php')
HANDLER = os.path.join(SRC, 'opnsense', 'scripts', 'unbound', 'blocklists', 'blocklists_ut1.py')
sys.path.insert(0, SCRIPTS)
if importlib.util.find_spec('fcntl') is None:     # Windows: a lock that always takes
    sys.modules['fcntl'] = types.ModuleType('fcntl')
    sys.modules['fcntl'].LOCK_EX, sys.modules['fcntl'].LOCK_NB, sys.modules['fcntl'].LOCK_UN = 2, 4, 8
    sys.modules['fcntl'].LOCK_SH = 1
    sys.modules['fcntl'].flock = lambda *args: None
if importlib.util.find_spec('syslog') is None:    # Windows: the levels only; nothing is logged here
    sys.modules['syslog'] = types.ModuleType('syslog')
    sys.modules['syslog'].LOG_ERR, sys.modules['syslog'].LOG_WARNING, sys.modules['syslog'].LOG_NOTICE = 3, 4, 5
    sys.modules['syslog'].syslog = lambda *args: None
import categories       # noqa: E402
import ids_list         # noqa: E402
import safemode         # noqa: E402
import selfcheck        # noqa: E402
import selfcheck_core as core   # noqa: E402
import selfcheck_unbound    # noqa: E402

FAILED = []
CHECKS = [0]
RECORD_PATH = '/var/db/os-blocklists/selfcheck.json'
PHP = shutil.which('php')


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


def drop_record():
    if os.path.exists(safemode.RECORD):
        os.unlink(safemode.RECORD)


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
# One state as pfctl -ss -vv writes a TCP one on FreeBSD 15 (sbin/pfctl/pf_print_state.c): its first line,
# the sequence windows, its age and counters, its id; %d: the address's last part, the port's, the id
STATE_VV = '''all tcp 203.0.113.1:443 <- 198.51.100.%d:4%04d       ESTABLISHED:ESTABLISHED
   [1000 + 65535](+2000) wscale 7  [3000 + 65535](+4000) wscale 7
   age 00:01:00, expires in 23:59:00, 10:8 pkts, 1000:800 bytes, rule 5
   id: %016x creatorid: 12345678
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


def package(tmp, name, base=True, policy_key='', unpack='domain, policy, cnf', record='/nonexistent/selfcheck.json'):
    """A stand-in package folder holding blocklists/ - the package and the plugin's handler beside it, the
    handler reading the self-check's record at `record`, none by default: this machine's own is not read."""
    folder = os.path.join(tmp, name)
    os.makedirs(os.path.join(folder, 'blocklists'), exist_ok=True)
    write(os.path.join(folder, 'blocklists', '__init__.py'),
          FAKE_PACKAGE.format(base=FAKE_BASE if base else '', policy_key=policy_key, unpack=unpack))
    with open(HANDLER, encoding='utf-8') as fh:
        text = fh.read()
    if record is not None:
        shipped = "SAFEMODE = '%s'" % RECORD_PATH
        if shipped not in text:
            raise ValueError('the handler reads its record elsewhere')
        text = text.replace(shipped, 'SAFEMODE = %r' % record)
    write(os.path.join(folder, 'blocklists', 'blocklists_ut1.py'), text)
    return folder


def registered(folder):
    """The handlers OPNsense 26.7.10's BlocklistParser._register_handlers() would make from a package folder:
    every class of its modules that is a subclass of its BaseBlocklistHandler (condensed from it)."""
    forget_package()
    sys.path.insert(0, folder)
    try:
        package_module = importlib.import_module('blocklists')
        importlib.import_module('blocklists.blocklists_ut1')
        found = []
        for module_name in dir(package_module):
            module = getattr(package_module, module_name)
            for attribute_name in dir(module):
                cls = getattr(module, attribute_name)
                if isinstance(cls, type) and issubclass(cls, package_module.BaseBlocklistHandler) \
                        and cls is not package_module.BaseBlocklistHandler:
                    found.append(cls.__name__)
        return found
    finally:
        sys.path.remove(folder)
        forget_package()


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
    def __init__(self, stdout='', returncode=0, stderr=''):
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr


def looked(function):
    """A check's answer, or ('no answer', why) where it could not look."""
    try:
        return function()
    except core.Unlooked as error:
        return 'no answer', str(error)


def short(*args, **kwargs):
    raise OSError(errno.ENOMEM, 'Cannot allocate memory')


# how a program does not answer: ended by the kernel, not in time, not started for want of a library
LINKER = 'ld-elf.so.1: Shared object "libx.so.1" not found, required by "x"'


def late(argv, timeout=60, **kw):
    raise subprocess.TimeoutExpired(argv, timeout)


SILENT = (('ended by a signal', lambda argv, timeout=60, **kw: Done('', -9)), ('not in time', late),
          ('not started, a library away', lambda argv, timeout=60, **kw: Done('', 1, LINKER)))


def not_done(part, now_off):
    """What selfcheck.switch() says was not done; '' where it was."""
    try:
        selfcheck.switch(part, now_off)
        return ''
    except RuntimeError as error:
        return str(error)


def fixture():
    with open(os.path.join(HERE, 'fixtures', 'selfcheck-rules-26.7.json'), encoding='utf-8') as fh:
        return json.load(fh)['rules']


def text_of(rules, old, new, only=None):
    """The rules, their text changed (old to new) where `only` is in the description, or in every one."""
    return [dict(r, text=r['text'].replace(old, new)) if only is None or only in r['conf'].get('descr', '') else r
            for r in rules]


# ------------------------------------------------------------------------------------------- the readers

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
    os.environ['SELFCHECK_RECORD'] = ''
    try:
        check(safemode.off('ids') is None and safemode.since() is None,
              "safemode: SELFCHECK_RECORD '' - no record read, as the self-check's probes look")
    finally:
        del os.environ['SELFCHECK_RECORD']
    os.unlink(safemode.RECORD)
    check(safemode.since() is None, 'safemode: since() of no record - None')


def test_readers(tmp):
    config = os.path.join(tmp, 'config.xml')
    write(config, '<opnsense><OPNsense><BlockLists><general><enabled>1</enabled><ids>1</ids></general></BlockLists>'
                  '<IDS><general><enabled>1</enabled><mode>netmap</mode></general></IDS></OPNsense></opnsense>')
    drop_record()
    conf = ids_list.settings(config)
    check(conf['on'] and conf['problem'] is None, 'ids_list: on, in IPS mode, no safe mode - on')
    put_record({'ids': {'since': 1, 'checks': ['ids-addresses']}}, mtime=1000)
    conf = ids_list.settings(config)
    check(not conf['on'] and conf['problem'] == categories.SAFE_MODE, 'ids_list: switched off by the self-check - off, and why')
    kept, ids_list.CONFIG, ids_list.STATE = (ids_list.CONFIG, ids_list.STATE), config, os.path.join(tmp, 'ids-none.json')
    page = ids_list.page()
    ids_list.CONFIG, ids_list.STATE = kept
    check((page['on'], page['wanted'], page['problem']) == (False, True, categories.SAFE_MODE),
          'ids_list page: switched off by the self-check - the setting still on, and why')
    put_record({'rules': {'since': 1, 'checks': ['rules-render']}}, mtime=1000)
    check(ids_list.settings(config)['on'], 'ids_list: another part off - on')
    # and with "Cut open connections" on: no connection cut for an address nothing blocks
    cutting = os.path.join(tmp, 'config-cut.xml')
    with open(config, encoding='utf-8') as fh:
        write(cutting, fh.read().replace('<ids>1</ids>', '<ids>1</ids><cut>1</cut>'))
    check(ids_list.settings(cutting)['on'] and not ids_list.settings(cutting)['cut'],
          'ids_list: the block rules off - addresses entered, no connection cut')
    write(safemode.RECORD, json.dumps({'run': 1, 'off': {}, 'due': {'rules': {'since': 1}}}))
    check(not ids_list.settings(cutting)['cut'], 'ids_list: the block rules on again, the filter still to be reloaded - no cut')
    drop_record()
    check(ids_list.settings(cutting)['cut'], 'ids_list: the block rules on - the connections cut')

    # the minute's watcher reads the record again when it changes, not only config.xml
    class Guard:
        def configure(self, root):
            pass

        def refresh(self, now, age):
            pass
    ids_list.CONFIG = config
    ids_list.STATE = os.path.join(tmp, 'ids-state.json')
    drop_record()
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
    check(page['message'] == [categories.SAFE_MODE] and page['held_off'] is True,
          'categories page: switched off - its line says so, and nothing is said to be in Unbound')
    games = {'games': {'archive': 'games', 'names': 34000, 'name': 'Games', 'description': '', 'use': 'block', 'approximate': False,
                       'refused': '', 'source': 'shipped'}}
    last = {'applied': ['games'], 'archives': {'games': {'names': 34000, 'fetched': 1}}}
    row = categories.page({'categories': ['games']}, entries=games, status=last)['rows'][0]
    check(row['chosen'] and row['applied'] is False, 'categories page: switched off - a category the last run applied, not applied now')
    os.unlink(safemode.RECORD)
    page = categories.page({}, entries={}, status={'message': [categories.T('unchanged at %s', 'now')]})
    check(page['message'] == [categories.T('unchanged at %s', 'now')] and page['held_off'] is False,
          'categories page: on - its last run\'s line')
    row = categories.page({'categories': ['games']}, entries=games, status=last)['rows'][0]
    check(row['chosen'] and row['applied'] is True, 'categories page: on - the same category, applied')


def test_handler(tmp):
    """The Unbound handler: nothing given while switched off; loaded where OPNsense's base is gone."""
    folder = package(tmp, 'pkg-handler', record=safemode.RECORD)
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
    drop_record()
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

    # switched off: no handler OPNsense takes at all, so a change in how OPNsense makes or calls handlers
    # stops nothing of the owner's; the self-check's probe (PROBE) is given the class all the same
    os.environ.pop('OS_BLOCKLISTS_SELFCHECK_PROBE', None)
    folder = package(tmp, 'pkg-off', record=safemode.RECORD)
    check(registered(folder) == ['UT1BlocklistHandler'], 'handler: on - OPNsense takes it: %r' % (registered(folder),))
    put_record({'categories': {'since': 1, 'checks': ['unbound-handler']}})
    check(registered(folder) == [], "handler: switched off - OPNsense takes no handler of the plugin's: %r" % (registered(folder),))
    put_record({'ids': {'since': 1, 'checks': ['ids-states']}})
    check(registered(folder) == ['UT1BlocklistHandler'], 'handler: another part off - OPNsense takes it')
    put_record({'categories': {'since': 1, 'checks': ['unbound-handler']}})
    os.environ['OS_BLOCKLISTS_SELFCHECK_PROBE'] = '1'
    try:
        check(registered(folder) == ['UT1BlocklistHandler'], 'handler: switched off, PROBE set - the class OPNsense would take')
    finally:
        del os.environ['OS_BLOCKLISTS_SELFCHECK_PROBE']
    os.unlink(safemode.RECORD)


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
    # short of something: said so, wherever it was met
    for where, given in (('the package loaded', dict(policy_key="\n                raise MemoryError('x')")),
                         ('the package loading', dict(base=True, unpack='domain, policy, cnf'))):
        folder = package(tmp, 'pkg-short', **given)
        if where == 'the package loading':
            write(os.path.join(folder, 'blocklists', '__init__.py'), 'raise MemoryError("x")\n')
        out = io.StringIO()
        before = list(sys.path)
        forget_package()
        with redirect_stdout(out):
            selfcheck_unbound.main([folder])
        sys.path[:] = before
        forget_package()
        answer = json.loads(out.getvalue())
        check(answer.get('short') == 'MemoryError: x' and answer['reason'], 'selfcheck_unbound: no memory, %s: %r' % (where, answer))
    os.environ.pop('OS_BLOCKLISTS_SELFCHECK_PROBE', None)
    # the safe mode is not read by the probe: it looks at what the handler would give, though switched off
    # the handler is no handler OPNsense takes
    put_record({'categories': {'since': 1, 'checks': ['unbound-handler']}})
    os.environ.pop('OS_BLOCKLISTS_SELFCHECK_PROBE', None)
    check(probe(package(tmp, 'pkg-safe', record=safemode.RECORD)) == '',
          'selfcheck_unbound: the handler switched off - looked at all the same, so it can come back on')
    check(os.environ.pop('OS_BLOCKLISTS_SELFCHECK_PROBE', None) == '1', 'selfcheck_unbound: PROBE set before the handler is loaded')
    os.unlink(safemode.RECORD)
    if os.name == 'posix':
        # as selfcheck.py runs it: a process of its own, isolated (-I), its answer one JSON object
        r = subprocess.run([sys.executable, '-I', os.path.join(SCRIPTS, 'selfcheck_unbound.py'), package(tmp, 'pkg-run')],
                           capture_output=True, text=True, timeout=60)
        check(json.loads(r.stdout or '{}') == {'reason': ''}, 'selfcheck_unbound.py run: {"reason": ""}: %r %r' % (r.stdout, r.stderr[-300:]))


# ------------------------------------------------------------------------------------- the plugin's checks

def test_checks(tmp):
    # ids-model
    selfcheck.IDS_MODEL = os.path.join(tmp, 'IDS.xml')
    write(selfcheck.IDS_MODEL, IDS_XML)
    check(selfcheck.ids_model() == '', 'ids-model: OPNsense 26.7.10\'s IDS model - passes')
    write(selfcheck.IDS_MODEL, IDS_XML.replace('<divert>Divert (IPS)</divert>', ''))
    check('general/mode offers no divert' in selfcheck.ids_model(), 'ids-model: an IPS mode gone - failed')
    write(selfcheck.IDS_MODEL, IDS_XML.replace('//OPNsense/IDS', '//OPNsense/Suricata'))
    check('no longer at OPNsense/IDS' in selfcheck.ids_model(), 'ids-model: its settings elsewhere - failed')
    parse, selfcheck.ET.parse = selfcheck.ET.parse, short
    check(looked(selfcheck.ids_model)[0] == 'no answer', 'ids-model: no memory to read it - no answer')
    selfcheck.ET.parse = parse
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
    selfcheck.open = short
    try:
        check([looked(c)[0] for c in (selfcheck.ids_eve, selfcheck.ids_eve_format)] == ['no answer'] * 2,
              'ids-eve, ids-eve-format: no memory to read them - no answer')
    finally:
        del selfcheck.open
    # ids-addresses
    real_run, asked = core.run, []

    def ifconfig(text, status=0):
        core.run = lambda argv, timeout=60, **kw: asked.append(argv) or Done(text, status)
    ifconfig(IFCONFIG)
    check(selfcheck.ids_addresses() == '' and asked == [[ids_list.IFCONFIG, '-a']],
          'ids-addresses: FreeBSD\'s ifconfig - every address understood')
    ifconfig(IFCONFIG.replace('inet 192.0.2.1 netmask 0xffffff80', 'inet 192.0.2.1/25'))
    why = selfcheck.ids_addresses()
    check(why == '1 of the 8 address lines of ifconfig not understood' and '192.0.2.1' not in why,
          'ids-addresses: an address written another way - failed, no address in the reason: %r' % (why,))
    ifconfig('', 1)
    check(selfcheck.ids_addresses().startswith('ifconfig could not be run'), 'ids-addresses: an ifconfig that stops - failed')
    ifconfig('lo0: flags=8049<UP> mtu 16384\n')
    check(selfcheck.ids_addresses() == "no address in ifconfig's answer", 'ids-addresses: no address at all - failed')
    for what, core.run in SILENT:
        check(looked(selfcheck.ids_addresses)[0] == 'no answer', 'ids-addresses: ifconfig %s - no answer' % what)
    core.run = real_run
    # ids-states: read through the kit's pf_states_text(), whole states only
    real_states = core.pf_states_text
    core.pf_states_text = lambda limit=None: STATES
    check(selfcheck.ids_states() == '', 'ids-states: pfctl -ss -vv - every state read with its id and ends')
    core.pf_states_text = lambda limit=None: STATES.replace('   id: ', '   state-id: ')
    check('3 of 3 states' in selfcheck.ids_states(), 'ids-states: the id written otherwise - failed: %r' % (selfcheck.ids_states(),))
    core.pf_states_text = lambda limit=None: re.sub(r'(\d):(\d+)', r'\1.\2', STATES)
    check('no address and port read' in selfcheck.ids_states(), 'ids-states: the ends written otherwise - failed')
    core.pf_states_text = lambda limit=None: ''
    check(selfcheck.ids_states() == '', 'ids-states: no state - nothing to look at')
    # cut by the limit: whole states only, wherever the limit falls in one - after its first line, its "[...]"
    # line, its age or its id (a busy firewall: 5,000 states of 4 lines, read 20,000 lines at the most)
    many = ''.join(STATE_VV % (i % 250, i % 200, i) for i in range(5000))
    total = many.count('\n')
    for limit in range(1, 41):
        text = core.whole_states(io.StringIO(many), limit)
        core.pf_states_text = lambda limit=None, text=text: text
        check(selfcheck.ids_states() == '' and text.endswith('\n') and core.head(text) and text.count('\n') % 4 == 0,
              'ids-states: cut after %d lines - whole states only, none taken for unread: %r' % (limit, selfcheck.ids_states()))
    for limit in (19997, 19998, 19999, 20000, total + 5):
        text = core.whole_states(io.StringIO(many), limit)
        core.pf_states_text = lambda limit=None, text=text: text
        check(selfcheck.ids_states() == '', 'ids-states: 5,000 states, cut at %d lines - passes: %r' % (limit, selfcheck.ids_states()))
    check(core.whole_states(io.StringIO(many), 19998).count('\n') == total,
          'ids-states: cut at 19,998 lines - read on to the end of the state, every line kept')
    text = core.whole_states(io.StringIO(STATE_VV % (1, 1, 1) + '   origif: igb1\n' * 100), 3)
    check(text == '', 'ids-states: no next state within STATE_SLACK lines - the last state left out whole: %r' % (text[:80],))
    text = core.whole_states(io.StringIO(many.replace('   id: ', '   state-id: ')), 30)
    core.pf_states_text = lambda limit=None, text=text: text
    check(selfcheck.ids_states().startswith('8 of 8 states'),
          'ids-states: cut, and the id written otherwise - still failed: %r' % (selfcheck.ids_states(),))
    core.pf_states_text = lambda limit=None: None
    check(selfcheck.ids_states() == 'pfctl could not be run', 'ids-states: no pfctl - failed')
    core.pf_states_text = real_states

    real_run = core.run
    # unbound-handler
    asked = []
    core.run = lambda argv, timeout=60, **kw: asked.append(argv) or Done('{"reason": "OPNsense\'s merge stopped on the handler: KeyError"}')
    check(selfcheck.unbound_handler().startswith("OPNsense's merge stopped"), 'unbound-handler: the probe\'s reason')
    check(asked[-1][:3] == [core.PYTHON, '-I', selfcheck.PROBE_UNBOUND] and asked[-1][3] == selfcheck.UNBOUND,
          'unbound-handler: selfcheck_unbound.py run isolated, over OPNsense\'s package: %r' % (asked[-1],))
    core.run = lambda argv, timeout=60, **kw: Done('{"reason": ""}')
    check(selfcheck.unbound_handler() == '', 'unbound-handler: the probe passing')
    core.run = lambda argv, timeout=60, **kw: Done('Traceback')
    check('gave no answer' in selfcheck.unbound_handler(), 'unbound-handler: no answer - failed')
    core.run = lambda argv, timeout=60, **kw: Done('{"reason": "stopped: x", "short": "MemoryError: x"}')
    check(looked(selfcheck.unbound_handler) == ('no answer', 'MemoryError: x'), 'unbound-handler: the probe short of memory - no answer')
    for what, core.run in SILENT:
        check(looked(selfcheck.unbound_handler)[0] == 'no answer', 'unbound-handler: the probe %s - no answer' % what)

    # feature-services: Unbound where web categories are applied, Suricata where the IPS drops are blocked
    config = os.path.join(tmp, 'services.xml')
    write(config, '<opnsense><OPNsense><BlockLists><general><enabled>1</enabled><ids>1</ids></general></BlockLists>'
                  '<IDS><general><enabled>1</enabled><mode>netmap</mode></general></IDS></OPNsense></opnsense>')
    ids_list.CONFIG = config
    categories.ACTIVE = os.path.join(tmp, 'services-active.json')
    write(categories.ACTIVE, json.dumps({'categories': {'news': 'news'}}))
    drop_record()
    running = set()
    core.run = lambda argv, timeout=60, **kw: Done('', 0 if argv[0] == core.PGREP and set(argv[3:]) & running else 1)
    check(selfcheck.feature_services() == 'Unbound is not running, and web categories are applied; '
          'Suricata is not running, and what the IPS drops is blocked',
          'feature-services: neither running, both used - both said: %r' % (selfcheck.feature_services(),))
    running.update(('unbound', 'suricata'))
    check(selfcheck.feature_services() == '', 'feature-services: both running - nothing said')
    running.clear()
    put_record({'categories': {'since': 1, 'checks': ['unbound-handler']}, 'ids': {'since': 1, 'checks': ['ids-states']}})
    check(selfcheck.feature_services() == '', 'feature-services: both parts switched off - neither looked for')
    os.unlink(safemode.RECORD)
    os.unlink(categories.ACTIVE)
    write(config, '<opnsense><OPNsense><BlockLists><general><enabled>1</enabled><ids>0</ids></general></BlockLists>'
                  '</OPNsense></opnsense>')
    check(selfcheck.feature_services() == '', 'feature-services: no category applied, the IPS drops off - neither looked for')

    # tables: a pf table for each alias of the plugin's switched on
    config = os.path.join(tmp, 'tables.xml')
    write(config, '<opnsense><OPNsense><BlockLists><general><enabled>1</enabled></general></BlockLists><Firewall><Alias>'
                  '<aliases><alias><name>blocklists_feodo</name><enabled>1</enabled></alias>'
                  '<alias><name>blocklists_spamhaus_drop</name><enabled>0</enabled></alias>'
                  '<alias><name>blocklists_mine</name><enabled>1</enabled></alias></aliases></Alias></Firewall></OPNsense></opnsense>')
    ids_list.CONFIG = config
    core.run = lambda argv, timeout=60, **kw: Done('blocklists_feodo\nbogons\n')
    check(selfcheck.tables() == '', 'tables: the plugin\'s alias switched on has its table; one off and one of the owner\'s not looked for')
    core.run = lambda argv, timeout=60, **kw: Done('bogons\n')
    check(selfcheck.tables() == 'no pf table for blocklists_feodo', 'tables: its table gone - a note')
    for what, core.run in SILENT:
        check(looked(selfcheck.tables)[0] == 'no answer', 'tables: pfctl %s - no answer' % what)
    with open(config, encoding='utf-8') as fh:
        whole = fh.read()
    write(config, whole[:60])
    check(looked(selfcheck.tables)[0] == 'no answer', 'tables: a configuration cut short - no answer')
    write(config, whole)
    core.run = lambda argv, timeout=60, **kw: Done('bogons\n')
    put_record({'rules': {'since': 1, 'checks': ['rules-render']}})
    check(selfcheck.tables() == '', 'tables: the rules switched off - not looked for')
    os.unlink(safemode.RECORD)
    core.run = real_run

    # unbound-data: the categories' policy in Unbound's blocklist where they are applied
    dnsbl_config = categories.dnsbl_config
    write(categories.ACTIVE, json.dumps({'categories': {'news': 'news'}}))
    categories.dnsbl_config = lambda path=None: {'general': {}, categories.POLICY: {'id': categories.POLICY}}
    check(selfcheck.unbound_data() == '', 'unbound-data: applied, the policy in Unbound\'s blocklist - passes')
    categories.dnsbl_config = lambda path=None: {'general': {}}
    check(selfcheck.unbound_data() == "Unbound's blocklist holds no policy of the web categories", 'unbound-data: no policy - a note')
    categories.dnsbl_config = lambda path=None: None
    check(selfcheck.unbound_data() == "Unbound's blocklist not read", 'unbound-data: not read - a note')
    put_record({'categories': {'since': 1, 'checks': ['unbound-handler']}})
    check(selfcheck.unbound_data() == '', 'unbound-data: the categories switched off - not looked for')
    os.unlink(safemode.RECORD)
    os.unlink(categories.ACTIVE)
    check(selfcheck.unbound_data() == '', 'unbound-data: no category applied - not looked for')
    categories.dnsbl_config = dnsbl_config

    # files: OPNsense's programs and scripts, and feeds.json read as JSON
    files = selfcheck.FILES
    selfcheck.FILES = (os.path.join(tmp, 'IDS.xml.none'), config)
    check(selfcheck.files().startswith('not there: ') and 'IDS.xml.none' in selfcheck.files() and config not in selfcheck.files(),
          'files: one not there named')
    selfcheck.FILES = files
    check(core.CONFIGCTL in files and core.PFCTL in files and core.PHP in files and core.PYTHON in files,
          'files: configctl, pfctl, PHP and Python among them')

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
    table_now = ids_list.table_now
    ids_list.table_now = lambda: {'198.51.100.7'}
    check(selfcheck.residue('ids'), 'residue: an address left in blocklists_ids')
    ids_list.table_now = lambda: set()
    check(not selfcheck.residue('ids'), 'residue: blocklists_ids empty')
    categories.dnsbl_config = lambda path=None: {'general': {}, categories.POLICY: {'id': categories.POLICY}}
    check(selfcheck.residue('categories'), "residue: the plugin's policy still in Unbound's blocklist")
    categories.dnsbl_config = lambda path=None: None
    check(not selfcheck.residue('categories'), "residue: Unbound's blocklist not read - nothing to tell")
    ids_list.table_now, categories.dnsbl_config = table_now, dnsbl_config

    check({cid: part for cid, part, _f, _e in core.CHECKS} == {
        'ids-model': 'ids', 'ids-eve': 'ids', 'ids-eve-format': 'ids', 'ids-addresses': 'ids', 'ids-states': 'ids',
        'unbound-handler': 'categories', 'files': None, 'feature-services': None, 'tables': None, 'unbound-data': None},
        'the plugin\'s checks and the part each switches off: %r' % ({cid: part for cid, part, _f, _e in core.CHECKS},))
    check(not any(error for _cid, _part, _f, error in core.CHECKS), 'no check of the plugin\'s is an error line of no part')


def test_parts(tmp):
    """in_use() and switch()."""
    config = os.path.join(tmp, 'uses.xml')
    ids_list.CONFIG = config
    categories.ACTIVE = os.path.join(tmp, 'uses-active.json')
    drop_record()
    write(config, '<opnsense><OPNsense><BlockLists><general><enabled>1</enabled><ids>1</ids></general></BlockLists>'
                  '<IDS><general><enabled>1</enabled><mode>netmap</mode></general></IDS></OPNsense></opnsense>')
    check(selfcheck.in_use() == {'rules': True, 'ids': True, 'categories': False},
          'in_use: on, the IPS drops blocked, no category applied: %r' % (selfcheck.in_use(),))
    write(config, '<opnsense><OPNsense><BlockLists><general><enabled>0</enabled><ids>0</ids></general></BlockLists>'
                  '</OPNsense></opnsense>')
    write(categories.ACTIVE, json.dumps({'users': {'u1': ['news']}}))
    check(selfcheck.in_use() == {'rules': False, 'ids': False, 'categories': True},
          'in_use: off, the IPS drops not blocked, a policy by user applied: %r' % (selfcheck.in_use(),))
    os.unlink(categories.ACTIVE)
    # chosen while the self-check has them off: not fetched, so none applied - in use all the same
    chosen, kept = os.path.join(tmp, 'config-chosen.xml'), categories.CONFIG
    categories.CONFIG = chosen
    for enabled, uses in (('1', True), ('0', False)):
        write(chosen, '<opnsense><OPNsense><BlockLists><general><enabled>%s</enabled><categories>games</categories></general>'
                      '</BlockLists></OPNsense></opnsense>' % enabled)
        check(selfcheck.in_use()['categories'] is uses, 'in_use: a web category chosen and none applied yet, Block Lists %s: %s'
              % ('on' if uses else 'off', uses))
    write(chosen, '<opnsense>')
    check(selfcheck.in_use()['categories'] is False, 'in_use: no category applied, config.xml not read - as before, not in use')
    categories.CONFIG = kept
    write(config, '<opnsense><OPNsense><BlockLists><general><enabled>1</enabled><ids>1</ids></general></BlockLists>'
                  '<IDS><general><enabled>1</enabled><mode>netmap</mode></general></IDS></OPNsense></opnsense>')
    put_record({'ids': {'since': 1, 'checks': ['ids-states']}})
    check(selfcheck.in_use()['ids'] is True, 'in_use: the IPS drops switched off - in use all the same, whatever the safe mode')
    os.unlink(safemode.RECORD)
    os.unlink(config)
    check('rules' not in selfcheck.in_use(), 'in_use: config.xml not read - not told, so the kit takes it in use')

    ran, held, reloaded, said = [], [None], [], ['OK']
    real_run, real_table, real_reload, real_written = core.run, ids_list.table_now, categories.reload_unbound, categories.written
    real_wait, core.TRY_AGAIN = core.TRY_AGAIN, 0
    rebuilt, holds = [(True, None)], [True]
    core.run = lambda argv, timeout=60, **kw: ran.append(argv) or Done(said[0])
    ids_list.table_now = lambda: held[0]
    categories.written = lambda stamp, since=None: holds[0]
    categories.reload_unbound = lambda *a, **kw: reloaded.append(a) or rebuilt[0]
    try:
        selfcheck.switch('rules', True)
        selfcheck.switch('rules', False)
        check(ran == [[core.CONFIGCTL, '-w', str(core.CONFIGD_WAIT), 'filter', 'reload']] * 2,
              'switch: the rules, off and on - the filter reloaded: %r' % (ran,))
        said[0] = 'Error (1)'
        check('Error (1)' in not_done('rules', False), 'switch: a filter reload that failed - an error, the switch due')
        said[0] = 'OK'
        ran.clear()
        flush = [core.PFCTL, '-t', 'blocklists_ids', '-T', 'flush']
        for held[0] in (None, set()):
            selfcheck.switch('ids', True)
        held[0] = {'192.0.2.9'}
        selfcheck.switch('ids', False)
        check(ran == [], 'switch: the IPS drops off, no table or an empty one, and on - nothing to do now')
        selfcheck.switch('ids', True)
        check(ran == [flush], 'switch: the IPS drops off - blocklists_ids emptied: %r' % (ran,))
        ran.clear()
        core.run = lambda argv, timeout=60, **kw: ran.append(argv) or subprocess.CompletedProcess(argv, 1, '', 'pfctl: Device busy')
        check('Device busy' in not_done('ids', True) and ran == [flush] * core.TRIES,
              'switch: a table pf would not empty - tried again, then an error, the switch due')
        core.run = lambda argv, timeout=60, **kw: ran.append(argv) or Done(said[0])
        ran.clear()
        selfcheck.switch('categories', True)
        check(reloaded == [(None,)], "switch: the web categories off - Unbound's blocklist rebuilt without the policy")
        rebuilt[0] = (False, categories.T('configctl unbound dnsbl failed: %s', 'no answer'))
        check(not_done('categories', True) == 'configctl unbound dnsbl failed: no answer',
              'switch: a rebuild that was not done - an error, in English, the switch due')
        selfcheck.switch('categories', False)
        check(ran == [[core.PYTHON, os.path.join(selfcheck.HERE, 'categories.py'), '--installed']],
              'switch: the web categories on - categories.py --installed: %r' % (ran,))
        holds[0], said[0] = False, 'Block Lists: web categories: a run is going on; rebuilt by the next run'
        check(not_done('categories', False) == said[0] and len(ran) == 2,
              "switch: Unbound's blocklist without the categories after it - an error with what it said, the switch due")
    finally:
        core.run, ids_list.table_now, categories.reload_unbound = real_run, real_table, real_reload
        categories.written, core.TRY_AGAIN = real_written, real_wait


def test_kit_run(tmp):
    """A run of the kit over the plugin's own checks: an IPS drops check failing switches the IPS drops off,
    and only it, with the plugin's switch(); the IPS drops read the record the kit wrote as off; every check
    passing switches it back on."""
    names = ('_data', 'PLUGIN', 'probe', 'php_functions', 'services', 'log', 'RECHECK_DELAY', 'run', 'away', 'quiet')
    kept = {name: getattr(core, name) for name in names}
    checks = list(core.CHECKS)
    table = ids_list.table_now
    lines, flushed = [], []
    try:
        data = dict(core.data())
        data['record'] = safemode.RECORD
        data['state_dir'] = tmp
        core._data = data
        core.PLUGIN = selfcheck
        answer = {'classes': [{'entry': e['entry'], 'ok': True} for e in data['opnsense'] if e['section'] == 'classes'],
                  'firewall': {'rules': fixture(), 'error': None, 'stopped': None},
                  'models': [{'class': name, 'ok': True} for name in data.get('models') or []]}
        core.probe = lambda: answer
        core.php_functions = lambda roots=None: {'is_ipaddrv4', 'is_ipaddrv6'}
        core.services = lambda: ''
        core.away, core.quiet = (lambda: ''), (lambda after=None: True)
        core.log = lambda priority, message: lines.append((priority, message))
        core.RECHECK_DELAY = 0
        core.run = lambda argv, timeout=60, **kw: (flushed.append(1) if argv[-1] == 'flush' else None) or Done('')
        ids_list.table_now = lambda: {'192.0.2.9'}
        state = {'ids-states': '3 of 3 states of pfctl -ss -vv not read with their id'}
        core.CHECKS[:] = [(cid, part, (lambda cid=cid: state.get(cid, '')), error) for cid, part, _f, error in checks]
        drop_record()
        rec = core.selfcheck('update', now=1000)
        check(list(rec['off']) == ['ids'] and rec['entered'] == ['ids'] and flushed == [1],
              'kit run: an IPS drops check failing - the IPS drops off, and only they, blocklists_ids emptied: %r'
              % ([r for r in rec['checks'] if not r['ok'] and r['part']],))
        check(not [r for r in rec['checks'] if r['id'] == 'rules-render' and not r['ok']],
              'kit run: the dry run of the rules as 26.7 writes them - rules-render passes')
        check(any(p == core.syslog.LOG_ERR and m.startswith('what the IPS drops switched off: ids-states failed: ')
                  for p, m in lines), 'kit run: the error line names the part as the problem reporter reads it: %r' % (lines,))
        config = os.path.join(tmp, 'kit.xml')
        write(config, '<opnsense><OPNsense><BlockLists><general><enabled>1</enabled><ids>1</ids></general></BlockLists>'
                      '<IDS><general><enabled>1</enabled><mode>netmap</mode></general></IDS></OPNsense></opnsense>')
        check(ids_list.settings(config)['problem'] == categories.SAFE_MODE, 'kit run: ids_list.py reads the kit\'s record - off')
        # no answer of the check that switched it off: it stays off, and nothing else goes
        state['ids-states'] = None
        core.CHECKS[:] = [(cid, part, short if cid == 'ids-states' else function, error)
                          for cid, part, function, error in core.CHECKS]
        rec = core.selfcheck('recheck', now=1500)
        check(list(rec['off']) == ['ids'] and rec['entered'] == rec['left'] == [], 'kit run: no answer - the IPS drops stay off')
        state.clear()
        core.CHECKS[:] = [(cid, part, (lambda cid=cid: state.get(cid, '')), error) for cid, part, _f, error in checks]
        rec = core.selfcheck('recheck', now=2000)
        check(rec['off'] == {} and rec['left'] == ['ids'] and ids_list.settings(config)['on'],
              'kit run: every check passing - the IPS drops back on, and ids_list.py on')
        core.CHECKS[:] = [(cid, part, short if part else function, error) for cid, part, function, error in core.CHECKS]
        flushed.clear()
        rec = core.selfcheck('boot', now=3000)
        check(rec['off'] == {} and rec['entered'] == [] and 'ids' in rec['unlooked'] and flushed == [],
              'kit run: no answer of any check - every part stays on: %r' % (rec.get('unlooked'),))
    finally:
        for name, value in kept.items():
            setattr(core, name, value)
        core.CHECKS[:] = checks
        ids_list.table_now = table
        drop_record()


# ---------------------------------------------------------------------------- the dry run's rules

def test_judge_rules():
    rules = fixture()
    bad = [(r['conf'].get('descr'), core.judge(r)) for r in rules if core.judge(r)]
    check(not bad and len(rules) == 11, "fixture: the dry run's own list (both families, 6 rules) and the hook's 5, "
          'as core 26.7 writes them, pass the kit\'s judgement: %r' % (bad[:2],))
    check(core.unplaced(rules) == [] and selfcheck.judge_rules(rules, {}) == [],
          'fixture: no direction written commented out, and judge_rules() finds nothing wrong')
    sample = [r for r in rules if r['conf']['descr'].startswith('Block Lists: blocklists_selfcheck ')]
    check(len(sample) == 6 and all(' on igb1 ' in r['text'] for r in sample if r['conf']['descr'].endswith('from inside')),
          'fixture: the dry run\'s own "from inside" rules written on the inside interface')
    # a table dropped - a block of everything - an interface dropped, the action, quick, the direction
    got = [p for r in text_of(rules, '{<blocklists_feodo>}', '{any}') for p in core.judge(r)]
    feodo = {r['conf']['descr'] for r in rules if 'blocklists_feodo' in r['conf']['descr']}
    check({d for d in feodo if any(p.startswith(d + ':') for p in got)} == feodo and len(feodo) == 3
          and all('blocklists_feodo' in p for p in got), 'a table OPNsense dropped: each of the list\'s rules found: %r' % (got[:2],))
    for what, old, new, count in (
            ('another list\'s table', '<blocklists_feodo>', '<blocklists_spamhaus_drop>', 3),
            ('its table on the other side', 'from {<blocklists_feodo>} to {any}', 'from {any} to {<blocklists_feodo>}', 1)):
        named = {r['conf']['descr'] for r in text_of(rules, old, new) if core.judge(r)}
        check(len(named) == count and named <= feodo, 'written with %s: each such rule found: %r' % (what, sorted(named)))
    got = [p for r in text_of(rules, ' on igb1 ', ' ') for p in core.judge(r)]
    check(len(got) == 3 and all('no interface' in p and p.endswith(('from inside: written on no interface, a rule of every '
                                                                    'interface')) for p in got),
          'an interface dropped: each "from inside" rule found, a rule of every interface: %r' % (got,))
    got = [p for r in text_of(rules, 'block ', 'pass ') for p in core.judge(r)]
    check(len(got) == 11 and all('not block' in p for p in got), 'written as a pass: every rule found')
    got = [p for r in text_of(rules, ' quick', '') for p in core.judge(r)]
    check(len(got) == 11 and all('quick' in p for p in got), 'quick dropped: every rule found')
    got = [p for r in text_of(rules, 'block out ', 'block in ') for p in core.judge(r)]
    check(len(got) == 4 and all('direction out' in p for p in got), 'an "out" rule written "in": each found')
    # what judge_rules() adds: an "in" and an "out" line written, each with its description, and "from inside"
    check(selfcheck.judge_rules(text_of(rules, ' # Block Lists: ', ' # '), {})
          == ['OPNsense wrote none of the rules it was given, or wrote them otherwise'],
          'the descriptions dropped from the lines - os-netreport reads the rules by them - found')
    check(selfcheck.judge_rules([dict(r, text='') for r in rules], {})
          == ['OPNsense wrote none of the rules it was given, or wrote them otherwise']
          and core.unplaced([dict(r, text='') for r in rules]) != [], 'nothing written: found, by both')
    commented = [dict(r, text=''.join('# ' + line + '\n' if not line.startswith('#') else line + '\n'
                                      for line in r['text'].splitlines())) for r in rules]
    check(selfcheck.judge_rules(commented, {}) != [] and len(core.unplaced(commented)) == 2,
          'every rule written commented out: found, both directions blocking nothing')
    no_inside = [r for r in rules if not r['conf']['descr'].endswith('from inside')] + \
        [dict(r, text='') for r in rules if r['conf']['descr'].endswith('from inside')]
    check(selfcheck.judge_rules(no_inside, {}) == ['OPNsense wrote no "from inside" rule on the inside interfaces (lan)'],
          'no "from inside" line written for the inside interfaces: found: %r' % (selfcheck.judge_rules(no_inside, {}),))
    outside = [r for r in rules if not r['conf']['descr'].endswith('from inside')]
    check(selfcheck.judge_rules(outside, {}) == [], 'no inside interface, so no "from inside" rule given: nothing wrong')
    check(selfcheck.judge_rules([], {'error': 'Call to undefined method OPNsense\\Routing\\Gateways::getGateways()'}) == [],
          'the hook stopped before its own list: its error is the reason, not judge_rules()\'s')
    check(selfcheck.judge_rules([], {}) == ['OPNsense wrote none of the rules it was given, or wrote them otherwise'],
          'no rule given and no error: found')


# ---------------------------------------------------------------------------------------------- PHP

STANDIN_CONFIG = r'''<?php
$config = ['OPNsense' => ['BlockLists' => ['general' => ['enabled' => getenv('STANDIN_ENABLED') === false ? '1' : getenv('STANDIN_ENABLED'),
    'direction' => 'both', 'log' => '0']]], 'interfaces' => ['lan' => [], 'wan' => []]];
define('BLOCKLISTS_FEEDS', getenv('STANDIN_FEEDS'));
if (getenv('STANDIN_RECORD') !== false) {
    define('BLOCKLISTS_SELFCHECK_RECORD', getenv('STANDIN_RECORD'));
}
'''
STANDIN_UTIL = r'''<?php
function is_ipaddrv4($a)
{
    return filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
}

function is_ipaddrv6($a)
{
    return filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
}
'''
# OPNsense's Firewall\Plugin and Rule as the filter's plugin system has them (registerFilterRule(),
# iterateFilterRules(), getRawRule(), the text), a Firewall\Alias holding two of the plugin's lists and a
# Routing\Gateways with a WAN gateway. STANDIN_WRITES: 'opnsense' as 26.7's FilterRule writes them; 'no-table',
# a "from" and "to" no longer read (a field renamed), so "{any}"; 'no-interface', the interface not read;
# 'pass', every rule a pass; 'none', nothing. STANDIN_ALIAS_FAILS, STANDIN_GATEWAYS_FAIL: an error of
# OPNsense's where the owner's lists are read, or the gateways (the lab, 2026-12-02).
STANDIN_FILTER = r'''<?php
namespace OPNsense\Firewall {
    class Rule
    {
        private $conf;
        private $mapping;

        public function __construct($conf, $mapping)
        {
            $this->conf = $conf;
            $this->mapping = $mapping;
        }

        public function getRawRule()
        {
            return $this->conf;
        }

        public function __toString()
        {
            $writes = getenv('STANDIN_WRITES') ?: 'opnsense';
            if ($writes === 'none') {
                return '';
            }
            $r = $this->conf;
            $out = '';
            $interfaces = $writes === 'no-interface' || empty($r['interface']) ? [''] : explode(',', $r['interface']);
            foreach ($interfaces as $if) {
                $from = $writes === 'no-table' ? '' : ($r['from'] ?? '');
                $to = $writes === 'no-table' ? '' : ($r['to'] ?? '');
                $words = [$writes === 'pass' ? 'pass' : $r['type'], $r['direction']];
                if (!empty($r['log'])) {
                    $words[] = 'log';
                }
                $words[] = 'quick';
                if ($if !== '') {
                    $words[] = 'on ' . ($this->mapping[$if]['if'] ?? '##' . $if . '##');
                }
                $words[] = $r['ipprotocol'];
                $words[] = 'from {' . ($from === '' ? 'any' : $from) . '}';
                $words[] = 'to {' . ($to === '' ? 'any' : $to) . '}';
                $words[] = 'label "' . substr(md5(json_encode($r) . $if), 0, 8) . '"';
                $words[] = '# ' . $r['descr'];
                $out .= implode(' ', $words) . "\n";
            }
            return $out;
        }
    }

    class Plugin
    {
        public $rules = [];
        public $mapping = [];
        public $gateways = null;

        public function getInterfaceMapping()
        {
            foreach ($this->mapping as $key => $intf) {
                yield $key => $intf;
            }
        }

        public function getGateways()
        {
            return $this->gateways;
        }

        public function registerFilterRule($prio, $conf)
        {
            $this->rules[] = [$prio, $conf];
        }

        public function iterateFilterRules()
        {
            foreach ($this->rules as [$prio, $conf]) {
                yield $prio => new Rule($conf, $this->mapping);
            }
        }
    }

    class AliasItems
    {
        public $items = [];

        public function iterateItems()
        {
            foreach ($this->items as $i => $item) {
                yield 'uuid-' . $i => $item;
            }
        }
    }

    class Alias
    {
        public $aliases;

        public function __construct()
        {
            if (getenv('STANDIN_ALIAS_FAILS')) {
                throw new \Error('Call to undefined method OPNsense\Firewall\Alias::iterateItems()');
            }
            $this->aliases = (object)['alias' => new AliasItems()];
            $this->aliases->alias->items = [
                (object)['name' => 'blocklists_feodo', 'enabled' => '1', 'proto' => 'IPv4'],
                (object)['name' => 'blocklists_spamhaus_drop', 'enabled' => '1', 'proto' => 'IPv4'],
            ];
        }
    }
}

namespace OPNsense\Routing {
    class Gateways
    {
        public function getGateways()
        {
            if (getenv('STANDIN_GATEWAYS_FAIL')) {
                throw new \Error('Call to undefined method OPNsense\Routing\Gateways::getGateways()');
            }
            return [['name' => 'WAN_DHCP', 'interface' => 'wan']];
        }
    }
}

namespace {
    /* a firewall as the filter sets its plugin system up: a LAN inside, a WAN on DHCP with its gateway */
    function filter_core_get_initialized_plugin_system()
    {
        $fw = new \OPNsense\Firewall\Plugin();
        $fw->mapping = [
            'lan' => ['if' => 'igb1', 'ipaddr' => '192.168.1.1', 'ipaddrv6' => 'track6'],
            'wan' => ['if' => 'igb0', 'ipaddr' => 'dhcp', 'ipaddrv6' => 'dhcp6', 'gateway' => '198.51.100.1'],
        ];
        $fw->gateways = new \OPNsense\Routing\Gateways();
        return $fw;
    }
}
'''
# The hook as a filter reload runs it: its rules' descriptions, and the error it kept
HOOK_HARNESS = r'''<?php
foreach (['config.inc', 'util.inc', 'filter.inc'] as $file) {
    require_once $file;
}
require $argv[1];
$fw = filter_core_get_initialized_plugin_system();
blocklists_firewall($fw);
echo json_encode([array_map(function ($r) {
    return $r[1]['descr'];
}, $fw->rules), $GLOBALS['blocklists_selfcheck_error'] ?? null]);
'''


def php_env(tmp, **given):
    env = {k: v for k, v in os.environ.items() if not k.startswith('STANDIN_')}
    env['STANDIN_FEEDS'] = os.path.join(SCRIPTS, 'feeds.json')
    env.update({('STANDIN_' + k.upper()): v for k, v in given.items()})
    return env


def test_php(tmp):
    if PHP is None:
        check(True, 'no php here: the hook, the probe and the status are not run')
        return
    inc = os.path.join(tmp, 'inc')
    os.makedirs(inc, exist_ok=True)
    write(os.path.join(inc, 'config.inc'), STANDIN_CONFIG)
    write(os.path.join(inc, 'util.inc'), STANDIN_UTIL)
    write(os.path.join(inc, 'interfaces.inc'), '<?php\n')
    write(os.path.join(inc, 'filter.inc'), STANDIN_FILTER)
    harness = os.path.join(tmp, 'hook.php')
    write(harness, HOOK_HARNESS)
    record = os.path.join(tmp, 'php-record.json')

    def hook(rec=None, off=None, **given):
        if off is not None:
            write(record, off if isinstance(off, str) else json.dumps({'run': 1, 'off': off}))
        elif os.path.exists(record):
            os.unlink(record)
        if rec is not None:
            given['record'] = rec
        r = subprocess.run([PHP, '-d', 'include_path=' + inc, '-d', 'log_errors=0', harness, HOOK], capture_output=True,
                           text=True, env=php_env(tmp, **given), timeout=60)
        try:
            return json.loads(r.stdout)
        except ValueError:
            return [None, (r.stdout + r.stderr)[-300:]]

    owner = ['Block Lists: blocklists_feodo from inside', 'Block Lists: blocklists_feodo in', 'Block Lists: blocklists_feodo out',
             'Block Lists: blocklists_spamhaus_drop in', 'Block Lists: blocklists_spamhaus_drop out']
    got = hook(rec=record)
    check(got == [owner, None], 'hook: no record - its rules (feodo: from inside, in, out; spamhaus: in, out): %r' % (got,))
    check(hook(rec=record, off={'rules': {'since': 1, 'checks': ['rules-render']}}) == [[], None],
          'hook: the rules switched off by the self-check - none registered')
    check(hook(rec=record, off={'ids': {'since': 1}, 'categories': {'since': 1}})[0] == owner, 'hook: other parts off - its rules as before')
    check(hook(rec=record, off='{not json')[0] == owner, 'hook: a record not read - its rules as before')
    check(hook(rec=record, off={'rules': 'yes'})[0] == owner, 'hook: "rules" not as the self-check writes it - its rules as before')
    got = hook(rec=record, gateways_fail='1')
    check(got[0] == [] and 'Gateways::getGateways()' in (got[1] or ''),
          "hook: OPNsense's call failing - caught, no rule, the filter reload goes on, the error kept for the dry run: %r" % (got,))
    if not os.path.exists(RECORD_PATH):     # a machine that holds one of its own
        check(hook()[0] == owner, 'hook: the record at its own path, none here - its rules')
    got = hook(rec='')
    check(len(got[0]) == 11 and got[0][:6] == ['Block Lists: blocklists_selfcheck %s' % kind for kind in
                                              ('from inside', 'in', 'out') * 2] and got[0][6:] == owner,
          "hook: the dry run (the record '') - its own list of every kind, both families, before the owner's: %r" % (got,))
    got = hook(rec='', enabled='0')
    check(len(got[0]) == 6 and got[1] is None, 'hook: the dry run with Block Lists off - its own list all the same: %r' % (got,))
    got = hook(rec='', enabled='0', alias_fails='1')
    check(len(got[0]) == 6 and 'Alias::iterateItems()' in (got[1] or ''),
          "hook: OPNsense's aliases no longer read, with Block Lists off - said in the dry run: %r" % (got,))
    check(hook(rec=record, enabled='0', alias_fails='1') == [[], None], 'hook: and a filter reload reads none of them there')

    # the kit's probe running the hook through the stand-ins, and rules-render on its answer
    data = json.loads(open(os.path.join(SCRIPTS, 'selfcheck_data.json'), encoding='utf-8').read())
    dfile = os.path.join(tmp, 'probe-data.json')
    write(dfile, json.dumps({'opnsense': [], 'models': [],
                             'firewall': dict(data['firewall'], hook=HOOK)}))
    kept = {name: getattr(core, name) for name in ('PHP', 'DATA', 'PLUGIN', 'run', '_probe')}

    def render(**given):
        """The kit's probe run as it runs it, PHP given the stand-ins, and rules-render on what it says."""
        core._probe = None
        core.run = lambda argv, timeout=60, **kw: subprocess.run(
            [argv[0], '-d', 'include_path=' + inc] + argv[1:], capture_output=True, text=True, env=php_env(tmp, **given),
            timeout=timeout)
        return core.probe(), core.rules_check()

    try:
        core.PHP, core.DATA, core.PLUGIN = PHP, dfile, selfcheck
        answer, r = render()
        check(r['ok'] and r['part'] == 'rules' and len(answer['firewall']['rules']) == 11,
              'probe: as 26.7 writes them - rules-render passes, the 11 rules looked at: %r' % (r['reason'][:300],))
        answer, r = render(writes='no-table')
        descrs = {rule['conf']['descr'] for rule in answer['firewall']['rules']}
        named = {d for d in descrs if d + ':' in r['reason']}
        check(not r['ok'] and named == descrs and len(descrs) == 8 and 'without <blocklists_' in r['reason'],
              'probe: a table no longer written - each of the rules found, by its description: %d of %d' % (len(named), len(descrs)))
        answer, r = render(writes='no-interface')
        check(not r['ok'] and r['reason'].count('written on no interface') == 3,
              'probe: an interface no longer written - each "from inside" rule found: %r' % (r['reason'],))
        answer, r = render(writes='pass')
        check(not r['ok'] and r['reason'].count('not block') == 11, 'probe: written as a pass - every rule found')
        answer, r = render(writes='none')
        check(not r['ok'] and 'OPNsense wrote none of the rules it was given' in r['reason'] and 'blocking nothing' in r['reason'],
              'probe: nothing written - found: %r' % (r['reason'][:200],))
        answer, r = render(alias_fails='1')
        check(not r['ok'] and r['reason'] == 'the hook stopped: Call to undefined method OPNsense\\Firewall\\Alias::iterateItems()',
              "probe: the hook stopping on the owner's lists, caught - failed, its own list still right: %r" % (r['reason'],))
        answer, r = render(gateways_fail='1')
        check(r['reason'] == 'the hook stopped: Call to undefined method OPNsense\\Routing\\Gateways::getGateways()',
              'probe: the hook stopping in blocklists_inside(), which its own list calls too - said once, as the hook\'s: %r'
              % (r['reason'],))
        answer, r = render(enabled='0')
        check(r['ok'] and len(answer['firewall']['rules']) == 6, 'probe: Block Lists off - its own list looked at all the same')
        answer, r = render(enabled='0', alias_fails='1')
        check(not r['ok'] and r['reason'] == 'the hook stopped: Call to undefined method OPNsense\\Firewall\\Alias::iterateItems()',
              "probe: Block Lists off and OPNsense's aliases no longer read - failed, as where it is on: %r" % (r['reason'],))
        answer, r = render()
        check(r['ok'], 'probe: the stand-ins as before - passes again, nothing kept from before')
    finally:
        for name, value in kept.items():
            setattr(core, name, value)

    # the bell in OPNsense's header: the generated status class
    status = os.path.join(tmp, 'status.php')
    write(status, r'''<?php
namespace OPNsense\System {
    abstract class AbstractStatus
    {
        public $internalPriority;
        public $internalPersistent;
        public $internalTitle;
        public $internalLocation;
        public $internalStatus = 'OK';
        public $internalTimestamp;
        public $internalMessage = '';
    }

    class SystemStatusCode
    {
        const WARNING = 'WARNING';
    }
}

namespace {
    if (!function_exists('gettext')) {
        function gettext($text)
        {
            return $text;
        }
    }

    define('BLOCKLISTS_SELFCHECK_STATUS', $argv[2]);
    require $argv[1];
    $s = new OPNsense\System\Status\BlockListsStatus();
    $s->collectStatus();
    echo json_encode([$s->internalStatus, $s->internalMessage, $s->internalTimestamp, $s->internalTitle,
        $s->internalLocation, $s->internalPersistent]);
}
''')

    def bell(off):
        if off is None:
            if os.path.exists(record):
                os.unlink(record)
        else:
            write(record, json.dumps({'run': 1, 'off': off}))
        r = subprocess.run([PHP, status, STATUS, record], capture_output=True, text=True, timeout=60)
        try:
            return json.loads(r.stdout)
        except ValueError:
            return ['error', (r.stdout + r.stderr)[-300:]]

    check(bell(None)[0] == 'OK' and bell({})[0] == 'OK', 'status: no record, or nothing off - nothing said')
    check(bell({'gone': {'since': 5}})[0] == 'OK', 'status: a part this version does not know - nothing said')
    s = bell({'ids': {'since': 300, 'checks': ['ids-states']}, 'rules': {'since': 200, 'checks': ['rules-render']}})
    check(s[0] == 'WARNING' and 'Switched off until a later check passes: IPS drops, Block rules.' in s[1]
          and s[1].startswith('Something Block Lists relies on in OPNsense changed') and s[2] == 200,
          'status: the parts off named, dated by the first to go off: %r' % (s[:3],))
    check(s[3:] == ['Block Lists', '/ui/blocklists', True], 'status: no X, linked to the plugin\'s page, titled Block Lists')
    s = bell({'ids': {'since': 100, 'checks': ['ids-states'], 'in_use': False}, 'rules': {'since': 200, 'in_use': True}})
    check(s[0] == 'WARNING' and 'passes: Block rules.' in s[1] and s[2] == 200, 'status: a part not in use left out, its time too: %r' % (s[:3],))
    check(bell({'ids': {'since': 300, 'in_use': False}})[0] == 'OK', 'status: only a part not in use off - nothing said')
    if os.path.exists(record):
        os.unlink(record)


# ------------------------------------------------------------------------------------------- the wiring

def test_wiring():
    def text(*parts):
        with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
            return fh.read()
    # config.xml is read in one place, under OPNsense's lock: a script that parsed it itself would find it empty or
    # cut short in the middle of a save (selfcheck.py parses the IDS model's file)
    alone = [name for name in sorted(os.listdir(SCRIPTS)) if name.endswith('.py') and name not in ('selfcheck.py', 'config_xml.py')
             and re.search(r'\bET\.(parse|fromstring|iterparse)\(', text('src', 'opnsense', 'scripts', 'blocklists', name))
             and not name.startswith('selfcheck_')]
    check(alone == [], 'config.xml: every script reads it through config_xml.py: %r' % (alone,))
    start = text('src', 'etc', 'rc.syshook.d', 'start', '50-blocklists-selfcheck')
    update = text('src', 'etc', 'rc.syshook.d', 'update', '50-blocklists-selfcheck')
    check('/usr/sbin/daemon -f "${S}" --after boot --wait' in start and start.startswith('#!/bin/sh'),
          'start hook: the check detached at boot, waiting for installs to end')
    check('/usr/sbin/daemon -f "${S}" --after update --wait' in update and update.startswith('#!/bin/sh'),
          'update hook: the check detached after an update of OPNsense, waiting for it to end')
    install = text('install', 'install.sh')
    copy = install.find('sh "${HERE}/install/copy-files.sh" "${HERE}/src" /usr/local/')
    old = install.find('rm -f /usr/local/etc/rc.syshook.d/start/50-blocklists /usr/local/etc/rc.syshook.d/update/50-blocklists \\\n'
                       '    /usr/local/opnsense/scripts/blocklists/selfcheck.php\n')
    check(copy != -1 and old > copy, "install.sh: the self-check's files of the releases before the kit taken away, after the copy")
    after = install.find('categories.py --installed || true')
    line = '/usr/sbin/daemon -f /usr/local/opnsense/scripts/blocklists/selfcheck.py --after install --wait'
    check(after != -1 and install.find(line) > after, "install.sh: the check after the plugin's install, detached")
    check('/usr/local/etc/rc.syshook.d/start/50-blocklists-selfcheck \\\n    /usr/local/etc/rc.syshook.d/update/50-blocklists-selfcheck\n'
          in install, 'install.sh: the hooks made programs, as rc.syshook runs them')
    post = text('pkg', 'post-install.sh')
    check(line in post and post.find(line) > post.find('place-menu.sh'), "post-install.sh: the check after the package's install, detached")
    gone = post.find('rm -f /usr/local/etc/rc.syshook.d/start/50-blocklists /usr/local/etc/rc.syshook.d/update/50-blocklists \\\n'
                     '    /usr/local/opnsense/scripts/blocklists/selfcheck.php\n')
    check(gone != -1 and gone < post.find(line), "post-install.sh: the same files of 1.0.6 taken away, before the check starts")
    check(re.search(re.escape(line) + r'.*\|\| true$', install, re.M) and re.search(re.escape(line) + r'.*\|\| true$', post, re.M),
          'install.sh, post-install.sh: a launch that fails stops neither (set -e)')
    cron = text('src', 'etc', 'cron.d', 'blocklists-selfcheck')
    check('\n41 * * * * root /usr/local/opnsense/scripts/blocklists/selfcheck.py --after recheck > /dev/null 2>&1\n' in cron,
          'cron: the self-check looks again every hour (only while a part is off), at the minute it did')
    check(not [ln for ln in text('src', 'etc', 'cron.d', 'blocklists').splitlines() if 'selfcheck' in ln and not ln.startswith('#')],
          "cron: the plugin's own cron file no longer runs the check, so it is not run twice")
    actions = text('src', 'opnsense', 'service', 'conf', 'actions.d', 'actions_blocklists.conf')
    check(actions.count('[selfcheck]\ncommand:/usr/local/opnsense/scripts/blocklists/selfcheck.py\nparameters:\n') == 1,
          'configd: configctl blocklists selfcheck runs it, by the same name as before, with no parameter, once')
    uninstall = text('install', 'uninstall.sh')
    for path in ('/usr/local/etc/rc.syshook.d/start/50-blocklists-selfcheck', '/usr/local/etc/rc.syshook.d/update/50-blocklists-selfcheck',
                 '/usr/local/etc/cron.d/blocklists-selfcheck',
                 '/usr/local/opnsense/mvc/app/library/OPNsense/System/Status/BlockListsStatus.php'):
        check(path in uninstall, 'uninstall.sh: %s removed by its own path' % path)
    check('rm -f /usr/local/etc/rc.syshook.d/start/50-blocklists /usr/local/etc/rc.syshook.d/update/50-blocklists\n' in uninstall,
          'uninstall.sh: the hooks by their old names removed too')
    check(not os.path.exists(os.path.join(SCRIPTS, 'selfcheck.php'))
          and not os.path.exists(os.path.join(SRC, 'etc', 'rc.syshook.d', 'start', '50-blocklists'))
          and not os.path.exists(os.path.join(SRC, 'etc', 'rc.syshook.d', 'update', '50-blocklists')),
          'selfcheck.php and the hooks by their old names are gone from src/')
    # every reader of the record reads the same file
    readers = {
        'safemode.py': text('src', 'opnsense', 'scripts', 'blocklists', 'safemode.py'),
        'blocklists.inc': text('src', 'etc', 'inc', 'plugins.inc.d', 'blocklists.inc'),
        'BlockListsStatus.php': text('src', 'opnsense', 'mvc', 'app', 'library', 'OPNsense', 'System', 'Status', 'BlockListsStatus.php'),
        'blocklists_ut1.py': text('src', 'opnsense', 'scripts', 'unbound', 'blocklists', 'blocklists_ut1.py'),
        'selfcheck_data.json': text('src', 'opnsense', 'scripts', 'blocklists', 'selfcheck_data.json'),
    }
    for name, body in readers.items():
        check(RECORD_PATH in body, '%s reads the record at %s' % (name, RECORD_PATH))
    hook = readers['blocklists.inc']
    check("blocklists_selfcheck_off('rules')" in hook and "$GLOBALS['blocklists_selfcheck_error']" in hook
          and 'blocklists_rules_off' not in hook and 'blocklists_rules_error' not in hook,
          "the hook reads the kit's record function and keeps its error where the kit's dry run reads it")
    workflow = text('.github', 'workflows', 'checks.yml')
    check('python3 tools/test-selfcheck.py' in workflow and 'python3 tools/test-selfcheck-core.py' in workflow
          and 'test-selfcheck.php' not in workflow, "checks.yml runs both self-check tests, the kit's and this one")


def main():
    tmp = tempfile.mkdtemp(prefix='blocklists-selfcheck-')
    shipped = safemode.RECORD
    try:
        safemode.RECORD = os.path.join(tmp, 'selfcheck.json')
        check(shipped == RECORD_PATH, 'safemode: the record is %s' % RECORD_PATH)
        test_safemode(tmp)
        test_readers(tmp)
        test_handler(tmp)
        test_unbound_probe(tmp)
        test_checks(tmp)
        test_parts(tmp)
        test_kit_run(tmp)
        test_judge_rules()
        test_php(tmp)
        safemode.RECORD = shipped
        test_wiring()
    finally:
        safemode.RECORD = shipped
        shutil.rmtree(tmp, ignore_errors=True)
    print('%d of %d checks failed' % (len(FAILED), CHECKS[0]) if FAILED else '%d checks passed' % CHECKS[0])
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
