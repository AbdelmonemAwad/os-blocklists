#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
"""The plugin's self-check, and its safe mode (2026-12-01): what Block Lists relies on in OPNsense and in its
own files, looked at as they are now, and the risky part whose assumption broke switched off until it holds
again.

    selfcheck.py                     look now (configctl blocklists selfcheck), and switch parts off or on
    selfcheck.py --after boot|update|install --wait
                                     the same, run by the hooks: first wait until no update, install or boot
                                     is going on (WAIT_LIMIT at the most)
    selfcheck.py --status            the last run's record (RECORD), read only

WHEN. At boot (rc.syshook.d/start/50-blocklists, once rc.bootup has loaded the filter and started the
services); after every update of OPNsense (rc.syshook.d/update/50-blocklists: OPNsense's core package runs
the "update" hooks from its +POST_INSTALL, at every install or update of it, whatever started the update -
System: Firmware, the console or opnsense-update); and after every install or update of this plugin
(pkg/post-install.sh, install/install.sh - the self-update runs the latter). The hooks start it detached:
an update is still in pkg's hands when they run, so it waits for OPNsense's firmware lock (FIRMWARE_LOCK,
held by every firmware run of the GUI's and the console's), for pkg, and for the boot to be over. An update
that ends in a reboot ends the wait too, and the boot's run looks instead.

WHAT (CHECKS; each {"id", "part", "ok", "reason"}). The part is what is switched off when it fails:
  rules       rules-api, rules-render (selfcheck.php): the classes and functions the rules hook calls, and
              its rules as OPNsense's own classes write them - each a quick block of its own table
  ids         ids-model, ids-eve, ids-eve-format, ids-addresses, ids-states: what the IPS drops reads -
              OPNsense's IDS settings (its IPS modes), where OPNsense has Suricata write its log, the blocked
              alerts in that log read as ids_list.py reads them, and the two things its guard keeps from
              ever being blocked by, read as it reads them: the firewall's own addresses (ifconfig) and pf's
              states (who has the GUI or SSH open)
  categories  unbound-handler (selfcheck_unbound.py): OPNsense's own Unbound blocklist update takes the
              plugin's handler as it should
and, switching nothing off (no part), what fails without being a risk - the page or a feature would not
work, and nothing is blocked wrongly for it: files (OPNsense's and the plugin's own), services (pf on,
configd, cron; Unbound where web categories are applied, Suricata where the IPS drops are blocked), tables
(a pf table for each list of the plugin's switched on), unbound-data (Unbound's blocklist holding the web
categories' policy where they are applied) and model (selfcheck.php: the plugin's model, apply.php's call).
A check that stops is failed, the error its reason. The plugin has no anchor of its own: its rules are in
the main ruleset, through the filter's plugin hook, and rules-render looks at them there.

SAFE MODE. A part with a failed check is switched off, and only that part - the others, and traffic, go on:
  rules       the rules hook registers no rule (it reads RECORD), and the filter is reloaded now: what was
              blocked by the lists passes, their aliases stay;
  ids         ids_list.py enters nothing and empties blocklists_ids (it reads RECORD within seconds), and
              the table is emptied now;
  categories  the Unbound handler gives nothing and categories.py fetches nothing (both read RECORD), and
              Unbound's blocklist is rebuilt now without the plugin's policy - the owner's own lists as before.
A part found off again by a later run is switched off again where something of it is left (residue()).
RECORD (/var/db/os-blocklists/selfcheck.json) keeps the last run - when, after what, OPNsense's version and
the plugin's, every check - and "off", each part switched off with when, by which checks, on which version.
OPNsense's status (the bell in its header) says which parts are off (BlockListsStatus.php, which reads
RECORD); each failed check of a part is a line of error in the system log, under blocklists, which
os-xgs-npu's problem reporter takes for a report of os-blocklists where it is installed - sent, kept for
the owner to send, or neither, as the owner chose there (its mode: automatic, manual, off). A failed check
of no part is a warning there, not a report.

LEAVING IT. A part is switched on again by the first run in which every check of its own passes: at the next
boot, after the next update of OPNsense or of the plugin, or a run by hand. There is no button to switch it
on while a check of its own fails: that check failing is the reason it is off. What breaks such a check is
OPNsense or the plugin changing, and what mends it is the next update of one of them - which runs this.

Never fails its caller: prints one JSON object and exits 0.
"""
import io
import json
import os
import re
import subprocess
import sys
import syslog
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import categories                                                        # noqa: E402
import cut                                                               # noqa: E402
import ids_list                                                          # noqa: E402
import ja4_cut                                                           # noqa: E402
import safemode                                                          # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
STATE_DIR = '/var/db/os-blocklists'
LOCK = os.path.join(STATE_DIR, 'selfcheck.lock')
PHP = '/usr/local/bin/php'
PYTHON = '/usr/local/bin/python3'
PROBE_PHP = os.path.join(HERE, 'selfcheck.php')
PROBE_UNBOUND = os.path.join(HERE, 'selfcheck_unbound.py')
UNBOUND = '/usr/local/opnsense/scripts/unbound'                 # OPNsense's blocklists package is here
IDS_MODEL = '/usr/local/opnsense/mvc/app/models/OPNsense/IDS/IDS.xml'
SURICATA = '/usr/local/opnsense/service/templates/OPNsense/IDS/suricata.yaml'
CORE_VERSION = '/usr/local/opnsense/version/core'
PLUGIN_VERSION = '/usr/local/opnsense/version/blocklists'       # a package install's
INSTALLED = '/usr/local/share/os-blocklists/installed.json'     # install/install.sh's
FIRMWARE_LOCK = '/tmp/pkg_upgrade.progress'     # held by OPNsense's firmware runs (scripts/firmware/launcher.sh)
BOOT_LOCK = '/var/run/booting'                  # held while rc.bootup runs (OPNsense's rc)
CONFIGCTL = '/usr/local/sbin/configctl'
PFCTL = '/sbin/pfctl'
PGREP = '/bin/pgrep'
LOGGER = '/usr/bin/logger'
TAG = 'blocklists'              # the problem reporter takes this program's error lines for os-blocklists
FILES = (
    # OPNsense's: what the page's Apply, the scripts and the cron entry call
    '/usr/local/opnsense/mvc/script/load_phalcon.php', CONFIGCTL, PFCTL, PHP, PYTHON,
    '/usr/local/opnsense/scripts/filter/update_tables.py', '/usr/local/opnsense/scripts/unbound/blocklists.py',
    # the plugin's own: the rules hook, its configd actions and its cron entry
    '/usr/local/etc/inc/plugins.inc.d/blocklists.inc',
    '/usr/local/opnsense/service/conf/actions.d/actions_blocklists.conf', '/usr/local/etc/cron.d/blocklists',
)
PARTS = {'rules': 'the block rules', 'ids': 'what the IPS drops', 'categories': 'the web categories'}
EVE_TAIL = 2 << 20              # bytes of Suricata's log read, from its end
STATE_LINES = 20000             # lines of pfctl -ss -vv read at the most
PROBE_TIMEOUT = 180             # seconds selfcheck.php or selfcheck_unbound.py may take
LOCK_WAIT = 300                 # seconds a run waits for another to end
WAIT_LIMIT = 7200               # seconds --wait waits for an update, an install or the boot to end
POLL = 5
SETTLE = 10                     # seconds after it ended, for the services it restarted


def log(priority, message):
    level = {syslog.LOG_ERR: 'err', syslog.LOG_WARNING: 'warning'}.get(priority, 'notice')
    try:
        subprocess.run([LOGGER, '-t', TAG, '-p', 'daemon.' + level, 'self-check: ' + message], timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass


def load(path, default):
    try:
        with open(path, encoding='utf-8') as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def save(path, data):
    """Written whole or not at all: to a file beside it, then renamed over it."""
    os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
    temp = path + '.new'
    with open(temp, 'w', encoding='utf-8') as handle:
        json.dump(data, handle, sort_keys=True)
        handle.write('\n')
    os.replace(temp, path)


def run(argv, timeout=60, **kwargs):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, **kwargs)


# ------------------------------------------------------------------------------------------- the checks

CHECKS = []


def check(cid, part):
    """A check of CHECKS: a function that returns '' where all is well, else the reason."""
    def add(function):
        CHECKS.append((cid, part, function))
        return function
    return add


@check('ids-model', 'ids')
def ids_model():
    """OPNsense's IDS model where ids_list.settings() reads it - OPNsense/IDS/general - with "enabled" and a
    "mode" that offers the IPS modes it takes for an IPS (ids_list.IPS_MODES)."""
    try:
        root = ET.parse(IDS_MODEL).getroot()
    except (OSError, ET.ParseError) as e:
        return "OPNsense's IDS model not read: %s" % e
    reasons = []
    if (root.findtext('mount') or '').strip() != '//OPNsense/IDS':
        reasons.append('its settings are no longer at OPNsense/IDS')
    general = root.find('items/general')
    if general is None or general.find('enabled') is None:
        reasons.append('no general/enabled')
    options = general.find('mode/OptionValues') if general is not None else None
    offered = {option.tag for option in options} if options is not None else set()
    missing = [mode for mode in ids_list.IPS_MODES if mode not in offered]
    if missing:
        reasons.append('general/mode offers no %s' % ', '.join(missing))
    return '; '.join(reasons)


@check('ids-eve', 'ids')
def ids_eve():
    """OPNsense's Suricata template still has the alerts written where ids_list.py reads them (EVE)."""
    try:
        with open(SURICATA, encoding='utf-8', errors='replace') as handle:
            text = handle.read()
    except OSError as e:
        return "OPNsense's Suricata template not read: %s" % e
    folder, name = os.path.split(ids_list.EVE)
    reasons = []
    if not re.search(r'^default-log-dir:\s*%s/?\s*$' % re.escape(folder), text, re.M):
        reasons.append('its log folder is no longer %s' % folder)
    if not re.search(r'^\s*filename:\s*%s\s*$' % re.escape(name), text, re.M):
        reasons.append('its eve log is no longer %s' % name)
    return '; '.join(reasons)


def blocked_alerts(data):
    """(alerts Suricata logged as blocked, of them those ids_list.alerts() reads) in the whole lines of data."""
    lines = data.split(b'\n')
    whole = b'\n'.join(lines[1:-1]) + b'\n' if len(lines) > 2 else b''
    found = 0
    for raw in whole.split(b'\n'):
        if b'"blocked"' not in raw:
            continue
        try:
            event = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        alert = event.get('alert')
        if event.get('event_type') == 'alert' and isinstance(alert, dict) and alert.get('action') == 'blocked':
            found += 1
    read = sum(1 for _ in ids_list.alerts(io.BytesIO(whole), {}))
    return found, read


@check('ids-eve-format', 'ids')
def ids_eve_format():
    """The blocked alerts at the end of Suricata's log, each read as ids_list.py reads one: its source
    address, protocol and signature (where none is logged, nothing to look at)."""
    try:
        with open(ids_list.EVE, 'rb') as handle:
            size = os.fstat(handle.fileno()).st_size
            handle.seek(max(0, size - EVE_TAIL))
            data = (b'\n' if size <= EVE_TAIL else b'') + handle.read(EVE_TAIL)
    except FileNotFoundError:
        return ''
    except OSError as e:
        return "Suricata's log not read: %s" % e
    found, read = blocked_alerts(data)
    if found > read:
        return '%d of the %d blocked alerts at the end of the log not read as the blocker reads them' % (found - read, found)
    return ''


def inet_lines(text):
    return [line for line in text.splitlines() if re.match(r'^\s+inet6?\s', line)]


@check('ids-addresses', 'ids')
def ids_addresses():
    """Every address line of ifconfig read as the guard reads it (ids_list.interfaces_of()): an address it
    does not understand is one of the firewall's it would not keep from being blocked."""
    text = ids_list.ifconfig_text()
    if text is None:
        return 'ifconfig could not be run'
    lines = inet_lines(text)
    if not lines:
        return "no address in ifconfig's answer"
    unread = [line for line in lines if not ids_list.interfaces_of(line)[0]]
    if unread:
        return '%d of the %d address lines of ifconfig not understood' % (len(unread), len(lines))
    return ''


def pf_states_text(limit=STATE_LINES):
    """The first `limit` lines of pfctl -ss -vv; None where it cannot be run."""
    try:
        process = subprocess.Popen([PFCTL, '-ss', '-vv'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    except OSError:
        return None
    lines = []
    try:
        for line in process.stdout:
            lines.append(line)
            if len(lines) >= limit:
                break
    finally:
        process.kill()
        process.wait()
    return ''.join(lines)


@check('ids-states', 'ids')
def ids_states():
    """pf's states read as the guard reads them (ja4_cut.states()): each with its id and its two ends -
    who has the GUI or SSH open is never blocked (where there is no state, nothing to look at)."""
    text = pf_states_text()
    if text is None:
        return 'pfctl could not be run'
    lines = [line for line in text.splitlines() if line.strip()]
    heads = [line for line in lines if not line[0].isspace()]
    if heads and lines[-1] is heads[-1]:
        heads.pop()             # a last state cut off by STATE_LINES, before its id
    if not heads:
        return ''
    states = ja4_cut.states(text)
    if len(states) < len(heads):
        return '%d of %d states of pfctl -ss -vv not read with their id' % (len(heads) - len(states), len(heads))
    if not any(ends for _sid, _proto, ends, _age, _over in states):
        return 'no address and port read in any state of pfctl -ss -vv'
    return ''


@check('unbound-handler', 'categories')
def unbound_handler():
    try:
        r = run([PYTHON, '-I', PROBE_UNBOUND, UNBOUND], timeout=PROBE_TIMEOUT)
        answer = json.loads(r.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        return 'selfcheck_unbound.py gave no answer: %s' % e
    return str(answer.get('reason') or '') if isinstance(answer, dict) else 'selfcheck_unbound.py gave no answer'


@check('files', None)
def files():
    missing = [path for path in FILES if not os.path.exists(path)]
    if not isinstance(load(cut.FEEDS, None), dict):
        missing.append(cut.FEEDS + ' (as JSON)')
    return 'not there: %s' % ', '.join(missing) if missing else ''


def running(*names):
    """Whether a process of one of these names runs (pgrep -x)."""
    try:
        return run([PGREP, '-x'] + list(names), timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def categories_applied():
    active = load(categories.ACTIVE, {})
    return isinstance(active, dict) and bool(active.get('categories') or active.get('users'))


@check('services', None)
def services():
    reasons = []
    try:
        if not re.search(r'^Status: Enabled', run([PFCTL, '-s', 'info'], timeout=30).stdout, re.M):
            reasons.append('pf is not enabled')
    except (OSError, subprocess.SubprocessError) as e:
        reasons.append('pfctl could not be run: %s' % e)
    try:
        if run([PGREP, '-f', 'configd.py'], timeout=10).returncode != 0:
            reasons.append('configd is not running')
    except (OSError, subprocess.SubprocessError):
        reasons.append('pgrep could not be run')
    if not running('cron'):
        reasons.append('cron is not running')
    if categories_applied() and not safemode.off('categories') and not running('unbound'):
        reasons.append('Unbound is not running, and web categories are applied')
    if ids_list.settings()['on'] and not running('suricata'):
        reasons.append('Suricata is not running, and what the IPS drops is blocked')
    return '; '.join(reasons)


@check('tables', None)
def tables():
    """A pf table for each alias of the plugin's switched on - where the rules are on: the filter declares
    one for each alias, and the rules match them."""
    if safemode.off('rules'):
        return ''
    try:
        root = ET.parse(ids_list.CONFIG).getroot()
    except (OSError, ET.ParseError) as e:
        return 'config.xml not read: %s' % e
    general = root.find('OPNsense/BlockLists/general')
    if general is not None and (general.findtext('enabled') or '1') != '1':
        return ''
    mine = cut.owned(cut.FEEDS)
    wanted = sorted(a.findtext('name') for a in root.findall('OPNsense/Firewall/Alias/aliases/alias')
                    if a.findtext('name') in mine and (a.findtext('enabled') or '1') == '1')
    if not wanted:
        return ''
    try:
        have = set(run([PFCTL, '-s', 'Tables'], timeout=60).stdout.split())
    except (OSError, subprocess.SubprocessError) as e:
        return 'pfctl could not be run: %s' % e
    missing = [name for name in wanted if name not in have]
    return 'no pf table for %s' % ', '.join(missing) if missing else ''


@check('unbound-data', None)
def unbound_data():
    """Where web categories are applied, Unbound's blocklist holds a policy of the plugin's."""
    if safemode.off('categories') or not categories_applied():
        return ''
    config = categories.dnsbl_config()
    if config is None:
        return "Unbound's blocklist not read"
    if not categories.ours(config):
        return "Unbound's blocklist holds no policy of the web categories"
    return ''


def from_php():
    """selfcheck.php's checks; where it gives no answer, its checks failed with that reason."""
    ids = (('rules-api', 'rules'), ('rules-render', 'rules'), ('model', None))
    try:
        r = run([PHP, PROBE_PHP], timeout=PROBE_TIMEOUT)
        given = json.loads(r.stdout).get('checks')
        if not isinstance(given, list):
            raise ValueError('no checks in its answer')
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError) as e:
        why = 'selfcheck.php gave no answer: %s' % e
        return [{'id': cid, 'part': part, 'ok': False, 'reason': why} for cid, part in ids]
    out = []
    for cid, part in ids:
        found = next((c for c in given if isinstance(c, dict) and c.get('id') == cid), None)
        if found is None:
            out.append({'id': cid, 'part': part, 'ok': False, 'reason': 'not in selfcheck.php\'s answer'})
        else:
            out.append({'id': cid, 'part': part, 'ok': found.get('ok') is True, 'reason': str(found.get('reason') or '')})
    return out


def checks():
    """Every check's result, selfcheck.php's first."""
    results = from_php()
    for cid, part, function in CHECKS:
        try:
            reason = function()
        except Exception as e:      # a check that stops is failed
            reason = 'the check stopped: %s: %s' % (type(e).__name__, e)
        results.append({'id': cid, 'part': part, 'ok': not reason, 'reason': reason or ''})
    return results


# ---------------------------------------------------------------------------------------- safe mode

def decide(before, results, now, version):
    """(off, entered, left): each part with a failed check of its own off - since when it was first, by the
    checks failing now - and the parts that just went off, and those just back on."""
    before = before if isinstance(before, dict) else {}
    off = {}
    for part in PARTS:
        failed = [r['id'] for r in results if r['part'] == part and not r['ok']]
        if failed:
            was = before.get(part) if isinstance(before.get(part), dict) else {}
            off[part] = {'since': was.get('since') or now, 'checks': failed, 'opnsense': was.get('opnsense') or version}
    entered = [part for part in off if part not in before]
    left = [part for part in PARTS if part in before and part not in off]
    return off, entered, left


def switch(part, now_off):
    """What makes a part's change take effect now, rather than at its next run."""
    try:
        if part == 'rules':
            # the rules hook reads RECORD at the reload: registered again, or not
            run([CONFIGCTL, 'filter', 'reload'], timeout=300)
        elif part == 'ids' and now_off:
            # ids_list.py empties it too, within seconds; this does not wait for it
            ids_list.flush()
        elif part == 'categories':
            if now_off:
                categories.reload_unbound(None)
            else:
                run([PYTHON, os.path.join(HERE, 'categories.py'), '--installed'], timeout=categories.RELOAD_TIMEOUT + 60)
    except (OSError, subprocess.SubprocessError) as e:
        log(syslog.LOG_ERR, '%s not switched %s now: %s' % (PARTS[part], 'off' if now_off else 'on', e))


RULES = '/tmp/rules.debug'          # the rules the last filter reload gave pf (filter.inc)


def residue(part):
    """Whether a part that is off still acts: a rule of the plugin's in what pf was given, an address in
    blocklists_ids, a policy of the plugin's in Unbound's blocklist. Switching it off may not have taken -
    a filter reload or a rebuild of Unbound's blocklist that failed or was cut short - so every run that
    finds the part off looks again, and switches it off again where something is left."""
    if part == 'rules':
        try:
            with open(RULES, encoding='utf-8', errors='replace') as handle:
                return any('# Block Lists: blocklists_' in line and not line.lstrip().startswith('#') for line in handle)
        except OSError:
            return False
    if part == 'ids':
        return bool(ids_list.table_now())
    if part == 'categories':
        return bool(categories.ours(categories.dnsbl_config() or {}))
    return False


def version(path):
    data = load(path, {})
    return str(data.get('product_version') or '') if isinstance(data, dict) else ''


def plugin_version():
    found = version(PLUGIN_VERSION)
    if found:
        return found
    installed = load(INSTALLED, {})
    commit = str(installed.get('commit') or '') if isinstance(installed, dict) else ''
    return commit[:12]


def selfcheck(after, now=None):
    """Look, switch, record, log: RECORD as written, with "entered" and "left"."""
    now = int(time.time() if now is None else now)
    previous = safemode.record()
    results = checks()
    opnsense = version(CORE_VERSION)
    off, entered, left = decide(previous.get('off'), results, now, opnsense)
    record = {'run': now, 'after': after, 'opnsense': opnsense, 'plugin': plugin_version(),
              'checks': results, 'off': off}
    # first the record, which the rules hook, ids_list.py and the Unbound handler read; then each change
    save(safemode.RECORD, record)
    for part in PARTS:
        if part in entered or (part in off and residue(part)):
            switch(part, True)
        elif part in left:
            switch(part, False)
    for r in results:
        if r['ok']:
            continue
        if r['part']:
            log(syslog.LOG_ERR, '%s switched off: %s failed: %s' % (PARTS[r['part']], r['id'], r['reason']))
        else:
            log(syslog.LOG_WARNING, '%s failed: %s' % (r['id'], r['reason']))
    for part in left:
        log(syslog.LOG_NOTICE, '%s switched on again: its checks pass' % PARTS[part])
    log(syslog.LOG_NOTICE, 'after %s, OPNsense %s: %d checks, %d failed; switched off: %s' % (
        after, opnsense or '?', len(results), len([r for r in results if not r['ok']]),
        ', '.join(PARTS[p] for p in off) or 'nothing'))
    return dict(record, entered=entered, left=left)


# ---------------------------------------------------------------------------------------------- waiting

def pkg_running():
    return running('pkg', 'pkg-static')


def quiet():
    """Whether no firmware run, pkg or boot is going on."""
    return not (categories.held(FIRMWARE_LOCK) or categories.held(BOOT_LOCK) or pkg_running())


def wait_quiet(limit=WAIT_LIMIT):
    """Until nothing is going on, and SETTLE seconds more; False where that took longer than limit."""
    until = time.monotonic() + limit
    while time.monotonic() < until:
        if quiet():
            time.sleep(SETTLE)
            if quiet():
                return True
        else:
            time.sleep(POLL)
    return False


def take(lock, wait):
    import fcntl
    until = time.monotonic() + wait
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            if time.monotonic() >= until:
                return False
            time.sleep(1)


def main(argv):
    if '--status' in argv:
        print(json.dumps(safemode.record(), sort_keys=True))
        return 0
    after = 'manual'
    if '--after' in argv:
        i = argv.index('--after')
        given = argv[i + 1] if i + 1 < len(argv) else ''
        after = given if given in ('boot', 'update', 'install') else 'manual'
    try:
        if '--wait' in argv and not wait_quiet():
            log(syslog.LOG_NOTICE, 'not run after %s: still going on after %d s; the next boot runs it' % (after, WAIT_LIMIT))
            print(json.dumps({'message': 'not run: an update, an install or the boot still going on'}))
            return 0
        os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
        with open(LOCK, 'a') as lock:
            if not take(lock, LOCK_WAIT):
                print(json.dumps({'message': 'another self-check is running', 'busy': True}))
                return 0
            print(json.dumps(selfcheck(after), sort_keys=True))
    except Exception as e:      # never fail the caller: a hook, an installer or configd
        log(syslog.LOG_ERR, 'stopped: %s' % e)
        print(json.dumps({'message': 'stopped: %s' % e}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
