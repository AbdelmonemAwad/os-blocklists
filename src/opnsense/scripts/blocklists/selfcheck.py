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
"""Block Lists' own checks for its self-check, and what switches each part off or on now. The common part - the
contract's checks, the firewall hook's dry run and its judgement, the safe mode, the waits and the locks - is
selfcheck_core.py beside this, which os-xgs-npu's tools/selfcheck/generate.py writes from selfcheck.json:

    selfcheck.py                     look now (configctl blocklists selfcheck), and switch parts off or on
    selfcheck.py --after boot|update|install --wait
                                     the same, run by the hooks (rc.syshook.d/start/50-blocklists-selfcheck,
                                     rc.syshook.d/update/50-blocklists-selfcheck) and the installers
    selfcheck.py --after recheck     the same, run by cron every hour (cron.d/blocklists-selfcheck), only
                                     while a part is off
    selfcheck.py --status            the last run's record, read only

THE PARTS, and the checks of this file that switch each off (the kit's are in selfcheck_core.py's WHAT):
  rules       the kit's opnsense-rules (Firewall\\Plugin, Firewall\\Alias, is_ipaddrv4(), is_ipaddrv6()) and
              rules-render - the hook's rules as OPNsense's own classes write them, the owner's lists and
              one of the dry run's own, blocklists_selfcheck (blocklists_selfcheck_sample() in the hook);
              judge_rules() below adds that OPNsense wrote an "in" and an "out" line, and a "from inside"
              one where an interface is inside, each with its description. The rules hook registers no rule
              while the part is off, and switch() reloads the filter now.
  ids         ids-model, ids-eve, ids-eve-format, ids-addresses, ids-states: what the IPS drops reads -
              OPNsense's IDS settings (its IPS modes), where OPNsense has Suricata write its log, the blocked
              alerts in that log read as ids_list.py reads them, and the two things its guard keeps from
              ever being blocked by, read as it reads them: the firewall's own addresses (ifconfig) and pf's
              states (who has the GUI or SSH open). ids_list.py enters nothing and empties blocklists_ids
              while the part is off, and switch() empties the table now.
  categories  unbound-handler (selfcheck_unbound.py): OPNsense's own Unbound blocklist update takes the
              plugin's handler as it should. The handler gives nothing and is no handler OPNsense takes,
              categories.py fetches nothing and only goes on writing down what is chosen, and switch() rebuilds
              Unbound's blocklist without the policy.
and, switching nothing off (a warning): files (OPNsense's programs and scripts the plugin calls, and
feeds.json read as JSON), feature-services (Unbound where web categories are applied, Suricata where the
IPS drops are blocked), tables (a pf table for each list of the plugin's switched on) and unbound-data
(Unbound's blocklist holding the web categories' policy where they are applied); the kit's own-files,
services (pf, configd, cron) and model (the plugin's model) beside them.

What a check could not look at - a program that did not end in time or was ended by the kernel, a library away in
the middle of an update, a firewall short of memory - is no answer: every part stays as it is, on or off, and the
next hour looks again.

Never fails its caller: selfcheck_core.main() prints one JSON object and returns 0.
"""
import io
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selfcheck_core as core                                            # noqa: E402

safemode = core.own('safemode')
categories = core.own('categories')
cut = core.own('cut')
ids_list = core.own('ids_list')
ja4_cut = core.own('ja4_cut')

HERE = os.path.dirname(os.path.abspath(__file__))
PROBE_UNBOUND = os.path.join(HERE, 'selfcheck_unbound.py')
UNBOUND = '/usr/local/opnsense/scripts/unbound'                 # OPNsense's blocklists package is here
IDS_MODEL = '/usr/local/opnsense/mvc/app/models/OPNsense/IDS/IDS.xml'
SURICATA = '/usr/local/opnsense/service/templates/OPNsense/IDS/suricata.yaml'
FILES = (
    # OPNsense's: what the page's Apply, the scripts and the cron entry call, and contract.json does not name
    core.CONFIGCTL, core.PFCTL, core.PHP, core.PYTHON,
    '/usr/local/opnsense/scripts/filter/update_tables.py', '/usr/local/opnsense/scripts/unbound/blocklists.py',
)
EVE_TAIL = 2 << 20              # bytes of Suricata's log read, from its end
RULES = '/tmp/rules.debug'      # the rules the last filter reload gave pf (filter.inc)
MARKER = 'Block Lists: '        # the start of every description of the hook's rules
SAMPLE = 'blocklists_selfcheck'     # the dry run's own list (blocklists_selfcheck_sample() in the hook)
# a line of the hook's ends in its description: "# Block Lists: <table> <in|out|from inside>"
LINE = re.compile(r'# Block Lists: (blocklists_[A-Za-z0-9_]+) (in|out|from inside)\s*$')


# ------------------------------------------------------------------------------------- what the IPS drops

@core.check('ids-model', 'ids')
def ids_model():
    """OPNsense's IDS model where ids_list.settings() reads it - OPNsense/IDS/general - with "enabled" and a
    "mode" that offers the IPS modes it takes for an IPS (ids_list.IPS_MODES)."""
    try:
        root = ET.parse(IDS_MODEL).getroot()
    except (OSError, ET.ParseError) as e:
        core.answer(e)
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


@core.check('ids-eve', 'ids')
def ids_eve():
    """OPNsense's Suricata template still has the alerts written where ids_list.py reads them (EVE)."""
    try:
        with open(SURICATA, encoding='utf-8', errors='replace') as handle:
            text = handle.read()
    except OSError as e:
        core.answer(e)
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


@core.check('ids-eve-format', 'ids')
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
        core.answer(e)
        return "Suricata's log not read: %s" % e
    found, read = blocked_alerts(data)
    if found > read:
        return '%d of the %d blocked alerts at the end of the log not read as the blocker reads them' % (found - read, found)
    return ''


def inet_lines(text):
    return [line for line in text.splitlines() if re.match(r'^\s+inet6?\s', line)]


@core.check('ids-addresses', 'ids')
def ids_addresses():
    """Every address line of ifconfig read as the guard reads it (ids_list.interfaces_of()): an address it
    does not understand is one of the firewall's it would not keep from being blocked. Without an answer
    of ifconfig's the guard lets nothing in."""
    ran = core.look([ids_list.IFCONFIG, '-a'], timeout=30)
    if ran.returncode:
        return 'ifconfig could not be run: %s' % core.ended(ran)
    lines = inet_lines(ran.stdout)
    if not lines:
        return "no address in ifconfig's answer"
    unread = [line for line in lines if not ids_list.interfaces_of(line)[0]]
    if unread:
        return '%d of the %d address lines of ifconfig not understood' % (len(unread), len(lines))
    return ''


@core.check('ids-states', 'ids')
def ids_states():
    """pf's states read as the guard reads them (ja4_cut.states()): each with its id and its two ends -
    who has the GUI or SSH open is never blocked (where there is no state, nothing to look at). Only whole
    states are read (the kit's pf_states_text()): one cut by the limit is not one the guard failed to read."""
    text = core.pf_states_text()
    if text is None:
        return 'pfctl could not be run'
    heads = [line for line in text.splitlines() if core.head(line)]
    if not heads:
        return ''
    states = ja4_cut.states(text)
    if len(states) < len(heads):
        return '%d of %d states of pfctl -ss -vv not read with their id' % (len(heads) - len(states), len(heads))
    if not any(ends for _sid, _proto, ends, _age, _over in states):
        return 'no address and port read in any state of pfctl -ss -vv'
    return ''


# --------------------------------------------------------------------------------------- the web categories

@core.check('unbound-handler', 'categories')
def unbound_handler():
    """selfcheck_unbound.py's reason; none of its own where it ran short of something ("short"), did not end in
    time, was ended by a signal or was not started for want of a library."""
    ran = core.look([core.PYTHON, '-I', PROBE_UNBOUND, UNBOUND], timeout=core.PROBE_TIMEOUT)
    try:
        answer = json.loads(ran.stdout)
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        return 'selfcheck_unbound.py gave no answer: %s' % (core.ended(ran) or 'nothing it said is one')
    if answer.get('short'):
        raise core.Unlooked(str(answer['short']))
    return str(answer.get('reason') or '')


# ----------------------------------------------------------------------------- of no part: a warning each

@core.check('files', None)
def files():
    missing = [path for path in FILES if not os.path.exists(path)]
    if not isinstance(core.load(cut.FEEDS, None), dict):
        missing.append(cut.FEEDS + ' (as JSON)')
    return 'not there: %s' % ', '.join(missing) if missing else ''


def categories_applied():
    active = core.load(categories.ACTIVE, {})
    return isinstance(active, dict) and bool(active.get('categories') or active.get('users'))


def categories_chosen():
    """Whether a web category is chosen, for every client or in a web policy, with Block Lists on: one chosen
    while they are switched off is not fetched, and so not among those applied."""
    conf = categories.settings()
    return bool(conf and (conf['enabled'] and conf['categories'] or categories.by_policy(conf)))


@core.check('feature-services', None)
def feature_services():
    """The services a feature of the plugin's needs, where it is used: Unbound where web categories are
    applied and on, Suricata where what the IPS drops is blocked. pf, configd and cron are the kit's
    services check."""
    reasons = []
    if categories_applied() and not safemode.off('categories') and not core.running('unbound'):
        reasons.append('Unbound is not running, and web categories are applied')
    if ids_list.settings()['on'] and not core.running('suricata'):
        reasons.append('Suricata is not running, and what the IPS drops is blocked')
    return '; '.join(reasons)


@core.check('tables', None)
def tables():
    """A pf table for each alias of the plugin's switched on - where the rules are on: the filter declares
    one for each alias, and the rules match them."""
    if safemode.off('rules'):
        return ''
    root = core.config(ids_list.CONFIG)
    general = root.find('OPNsense/BlockLists/general')
    if general is not None and (general.findtext('enabled') or '1') != '1':
        return ''
    mine = cut.owned(cut.FEEDS)
    wanted = sorted(a.findtext('name') for a in root.findall('OPNsense/Firewall/Alias/aliases/alias')
                    if a.findtext('name') in mine and (a.findtext('enabled') or '1') == '1')
    if not wanted:
        return ''
    ran = core.look([core.PFCTL, '-s', 'Tables'], timeout=60)
    if ran.returncode:
        return 'pfctl could not be run: %s' % core.ended(ran)
    have = set(ran.stdout.split())
    missing = [name for name in wanted if name not in have]
    return 'no pf table for %s' % ', '.join(missing) if missing else ''


@core.check('unbound-data', None)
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


# ------------------------------------------------------------------------------- the dry run's rules

def judge_rules(rules, dry):
    """More reasons about the dry run's rules than the kit's judge() gives - which looks at each rule's
    action, direction, quick, interface and table: OPNsense wrote, among the lines it did not comment out,
    an "in" and an "out" line of the hook's, and a "from inside" one where the dry run's own list was given
    inside interfaces - each ending in its description, which os-netreport reads the rule by. Where the
    hook stopped before its own list was registered, the hook's error is the reason."""
    seen = {'in': 0, 'out': 0, 'from inside': 0}
    given, inside = 0, ''
    for rule in rules:
        conf = rule.get('conf') if isinstance(rule.get('conf'), dict) else {}
        descr = str(conf.get('descr') or '')
        if descr.startswith(MARKER + SAMPLE + ' '):
            given += 1
            if descr == MARKER + SAMPLE + ' from inside':
                inside = str(conf.get('interface') or '')
        for line in str(rule.get('text') or '').splitlines():
            found = LINE.search(line)
            if found and not line.lstrip().startswith('#'):
                seen[found.group(2)] += 1
    if not given and dry.get('error'):
        return []
    if not seen['in'] or not seen['out']:
        return ['OPNsense wrote none of the rules it was given, or wrote them otherwise']
    if inside and not seen['from inside']:
        return ['OPNsense wrote no "from inside" rule on the inside interfaces (%s)' % inside]
    return []


# ------------------------------------------------------------------------------------------- safe mode

def in_use():
    """{part: whether its feature is turned on}: the block rules where Block Lists is on; what the IPS drops
    where "Block what the IPS drops" is on, whatever the safe mode (ids_list.settings()'s "wanted"); the web
    categories where some are applied or chosen. Where it cannot be told, in use."""
    uses = {}
    try:
        conf = ids_list.settings()
        if conf.get('read'):
            uses['rules'] = (conf['root'].findtext('OPNsense/BlockLists/general/enabled') or '1').strip() == '1'
            uses['ids'] = bool(conf.get('wanted'))
    except Exception:
        pass
    try:
        uses['categories'] = categories_applied() or categories_chosen()
    except Exception:
        pass
    return uses


def switch(part, now_off):
    """What makes a part's change take effect now, rather than at its next run. What was not done here is an
    error: the kit logs it, under blocklists, and an hourly look does it, if the part's own next run has not."""
    if part == 'rules':
        # the rules hook reads the record at the reload: registered again, or not
        core.configctl('filter', 'reload')
    elif part == 'ids' and now_off:
        # ids_list.py empties it too, within seconds; this does not wait for it
        if ids_list.table_now():
            core.step([core.PFCTL, '-t', ids_list.ALIAS, '-T', 'flush'], timeout=60)
    elif part == 'categories':
        if now_off:
            done, error = categories.reload_unbound(None)
            if not done:
                raise RuntimeError(categories.english(error))
        else:
            # what it cannot do now it owes to its next run, within five minutes
            ran = core.step([core.PYTHON, os.path.join(HERE, 'categories.py'), '--installed'],
                            timeout=categories.RELOAD_TIMEOUT + 60)
            if not categories.written(categories.expected()):
                raise RuntimeError(' '.join((ran.stdout or '').split())[:300] or 'categories.py gave no answer')


def residue(part):
    """Whether a part that is off still acts: a rule of the plugin's in what pf was given, an address in
    blocklists_ids, a policy of the plugin's in Unbound's blocklist. Switching it off may not have taken -
    a filter reload or a rebuild of Unbound's blocklist that failed or was cut short - so every run that
    finds the part off looks again, and switches it off again where something is left."""
    if part == 'rules':
        return core.rules_debug_has('# ' + MARKER + 'blocklists_', RULES)
    if part == 'ids':
        return bool(ids_list.table_now())
    if part == 'categories':
        return bool(categories.ours(categories.dnsbl_config() or {}))
    return False


if __name__ == '__main__':
    sys.exit(core.main(sys.argv[1:], sys.modules[__name__]))
