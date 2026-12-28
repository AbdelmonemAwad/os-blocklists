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
"""A user's TLS connection cut by the server name it asks for, where a web policy by user blocks that
name for that user.

    sni_cut.py              one reading of what the log gained (the page's Apply, configctl blocklists sni)
    sni_cut.py --for 58     the same every EVERY seconds for 58 seconds (cron, every minute)
    sni_cut.py --status     the last run's record

THE SERVER NAME is read from the Intrusion Detection's eve.json: Suricata writes a "tls" line for each TLS
connection it sees, and in it the name the client asked for (SNI, "sni") where its TLS log carries it -
Services: Intrusion Detection: Administration, advanced mode: Enable eve TLS logging, and sni among Eve
TLS custom logging, which overrides extended where it is set, or Eve TLS extended logging, which writes the
certificates too (policies.sni_problem()). Either keeps every client's server names for as long as the
Intrusion Detection keeps its logs. Nothing of the Intrusion Detection is turned on here: the page says what
is missing. IDS mode, which only listens, is enough; Suricata must see the users' own addresses - on the
interface they are on, before NAT - as os-useridentity maps those. Where it listens only on interfaces that
lead to a gateway (WAN, OPNsense's default) the tab says so (policies.nat_problem()), and where the IPv4 TLS
lines read come only from the firewall's own address, this line does (seen()): it sees the users' IPv4
connections after NAT, from an address no policy holds. IPv6, not translated, is read all the same.

FOR EACH SUCH LINE whose client (src_ip) a policy holds now (policies.resolve(): an address os-useridentity
maps to one user now, with all that reaches the firewall from it, never one of the firewall's or one it
depends on), the name and each name above it are looked for in the UT1 categories the policies
holding that user block - the files categories.py keeps for them - and where one holds it and no exception
of the Web categories tab covers it, the connection's pf states are killed by id: those of its two ends,
made no later than the line (ja4_cut.to_cut(), as for a JA4 fingerprint), each counted for the first
policy that blocks the name. Where os-xgs-npu is installed the connection is dropped on the coprocessor
first (os-xgs-npu's hwdrop.drop_ends(), in a thread with a deadline, as ja4_cut.py calls it); its count is
in the summary and the system log. One line in the system log for each connection cut, under
blocklists-sni: the policy, the client's address and the name - and the user's name only where
os-useridentity's own "Log user names" is on.

NEVER CUT: a line older than the user's mapping (the address may have been another's then) or with no time;
an address os-useridentity does not map, maps to two users within its lifetime, or not to a user a policy
holds; and a connection with an end that is the firewall's own (where the firewall's addresses cannot be
read, none at all) - so a connection to its web GUI or SSH is never cut, and no one is locked out by a cut.
What else an address has open does not matter: one with a connection to the web GUI or SSH is held like
any other - a bare TCP connection to those ports, which any client may open, would otherwise let a held user
keep every connection. At most BUDGET connections are cut at a reading; the rest at the next, from that line.

THE LOG is read as ids_list.py reads it, from where the last reading stopped (its inode, offset and first
bytes, kept in STATUS): after a rotation the old log's rest (eve.json.0) first, then the new one from its
start; a log emptied in place, or grown again past the offset, from its start; a last line not yet ended
left for the next reading. Turned on - or the TLS log made to carry the name - it begins at the log's end:
nothing logged before is cut. The minute's run, on but with no server name logged, keeps watching the
settings, so it begins within EVERY seconds of the Intrusion Detection's change, not at the next minute.
Off, nothing is read, and it begins at the end again when it is on. Where no
address is held, the log is passed over to its end, unread. Never fails its caller: prints one JSON object
and exits 0; what it could not do is in the answer, in STATUS and in the system log.
"""
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import categories                                                        # noqa: E402
import cut                                                               # noqa: E402
import ja4_cut                                                           # noqa: E402
import policies                                                          # noqa: E402
from categories import T, english                                       # noqa: E402

CONFIG = '/conf/config.xml'
EVE = '/var/log/suricata/eve.json'
STATE_DIR = '/var/db/os-blocklists/sni'
STATUS = os.path.join(STATE_DIR, 'status.json')
LOCK = os.path.join(STATE_DIR, 'lock')
PFCTL = '/sbin/pfctl'
TAG = 'blocklists-sni'
EVERY = 2               # seconds between two readings of the log in --for
BUDGET = 200            # connections one reading may cut; the rest at the next, from that line
WHO_EVERY = 60          # seconds between two readings of who the policies hold, os-useridentity's files unchanged
OWN_EVERY = 60          # seconds between two readings of the firewall's own addresses
HEAD = 256              # bytes of the log's start kept, to tell it from a log emptied and grown again
LOCK_WAIT = 30          # seconds the minute's run waits for the last one to end
NAT_LINES = 20          # IPv4 lines from the firewall's own address, and none from a client's, that say NAT hides the users
NAME = re.compile(r'^(?=.{1,253}\Z)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+\Z')


def log(message):
    try:
        subprocess.run(['/usr/bin/logger', '-t', TAG, '-p', 'daemon.notice', message], timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass


def load(path, default):
    try:
        with open(path, encoding='utf-8') as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def save(path, data):
    """Through a temporary file beside it, renamed over it: a reader never meets half a file."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.' + os.path.basename(path) + '.')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            json.dump(data, fh, indent=1, sort_keys=True)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def server_name(value):
    """The name a TLS client asked for, lowercased and its final dot dropped, or None where it is not a
    host name of two labels or more (an address, a single label, anything else)."""
    if not isinstance(value, str):
        return None
    name = value.strip().lower()
    name = name[:-1] if name.endswith('.') else name
    if not NAME.match(name):
        return None
    try:
        ipaddress.ip_address(name)
        return None
    except ValueError:
        return name


def tls_lines(fh, at):
    """Every TLS line with a server name from fh's position, as an event, one at a time
    (ja4_cut.eve_lines())."""
    for start, raw in ja4_cut.eve_lines(fh, at, (b'"event_type":"tls"', b'"sni"')):
        try:
            ev = json.loads(raw)
            tls = ev.get('tls') if isinstance(ev.get('tls'), dict) else {}
            name = server_name(tls.get('sni'))
            if ev.get('event_type') != 'tls' or name is None:
                continue
            yield {
                'sni': name, 'at': ja4_cut.stamp(ev.get('timestamp')), 'proto': str(ev.get('proto', '')).lower(),
                'src': (str(ipaddress.ip_address(ev['src_ip'])), int(ev['src_port'])),
                'dst': (str(ipaddress.ip_address(ev['dest_ip'])), int(ev['dest_port'])),
                'offset': start,
            }
        except (ValueError, KeyError, TypeError, AttributeError):
            continue


def head_of(path, length=HEAD):
    """[how many bytes, their digest] of the log's start, as ids_list.py keeps it."""
    try:
        with open(path, 'rb') as fh:
            data = fh.read(length)
    except OSError:
        return None
    return [len(data), hashlib.sha1(data).hexdigest()]


def pf_states():
    """`pfctl -ss -vv`, or None where it cannot be read."""
    try:
        r = subprocess.run([PFCTL, '-ss', '-vv'], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def kill(state_id):
    try:
        return subprocess.run([PFCTL, '-k', 'id', '-k', state_id], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def drop_in_hardware(groups):
    """The connections being cut - (protocol, ends) of each state - dropped on the coprocessor by
    os-xgs-npu's hwdrop.drop_ends(), as ja4_cut.py drops those of a fingerprint: how many; UNKNOWN when the
    step was left at its deadline or failed; None without os-xgs-npu."""
    hw = ja4_cut.hwdrop()
    if hw is None:
        return None
    try:
        n = int(ja4_cut.within(ja4_cut.HW_DEADLINE, lambda stop: hw.drop_ends([(proto, ja4_cut.Until(ends, stop))
                                                                              for proto, ends in groups])) or 0)
    except ja4_cut.HardwareBusy:
        log('dropping in hardware: a step left at its deadline still runs, none started beside it; '
            'how many were dropped is not known, the pf cut goes on')
        return ja4_cut.UNKNOWN
    except ja4_cut.HardwareLate:
        log('dropping in hardware took more than %d s: left there, how many were dropped is not known, '
            'the pf cut goes on' % ja4_cut.HW_DEADLINE)
        return ja4_cut.UNKNOWN
    except Exception as e:      # it says it never raises; a cut is not stopped by it if it does
        log('dropping in hardware failed, how many were dropped is not known: %s' % e)
        return ja4_cut.UNKNOWN
    log('%d connection%s dropped in hardware' % (n, '' if n == 1 else 's'))
    return n


class Watch:
    """The readings of one run: who the policies hold and the names they block, kept in memory and read
    again when config.xml or os-useridentity's files change; the log's place, saved at the end."""

    def __init__(self):
        state = load(STATUS, {})
        self.state = state if isinstance(state, dict) else {}
        if not isinstance(self.state.get('totals'), dict):
            self.state['totals'] = {}
        self.config_mtime, self.conf, self.root = None, None, None
        self.who_key, self.who_at, self.own_at = None, None, None
        self.resolved, self.why, self.own, self.depends, self.problem = {'addresses': {}}, None, None, None, None
        self.nets, self.nat = None, None
        self.entries, self.names, self.changed = {}, {}, False

    def reload(self, now):
        try:
            m = os.stat(CONFIG).st_mtime
        except OSError:
            m = None
        conf = categories.settings(CONFIG) if m != self.config_mtime or self.conf is None else None
        # not read: what was read last stands, and it is asked again at the next reading
        if conf is not None or self.conf is None:
            self.config_mtime = m
            self.conf = conf or {'enabled': False, 'exceptions': [], 'policies': policies.read(None), 'root': None}
            self.root = self.conf['root']
            self.problem = policies.sni_problem(self.root)
            self.nat = policies.nat_problem(self.root)
            self.entries = categories.catalogue()
            self.who_at = self.own_at = None
            # what the TLS lines of IPv4 showed (seen()), counted again from a change of the settings
            nat = self.state.get('nat') if isinstance(self.state.get('nat'), dict) else {}
            if nat.get('config') != m:
                self.state['nat'] = {'config': m, 'after': 0, 'before': 0}
        mine = self.conf['policies']
        if not mine['on']:
            return
        if self.own_at is None or now - self.own_at >= OWN_EVERY:
            self.own_at = now
            self.own = policies.own_addresses(self.root)
            self.nets = policies.own_networks()
            self.depends = policies.infrastructure(self.root)       # gateways, DNS servers, VPN peers
            self.who_at = None
        key = []
        for path in (policies.MAP, policies.GROUPS):
            try:
                info = os.stat(path)
                key.append((info.st_ino, info.st_mtime, info.st_size))
            except OSError:
                key.append(None)
        if key != self.who_key or self.who_at is None or now - self.who_at >= WHO_EVERY:
            self.who_key, self.who_at = key, now
            entries, groups, error, note = policies.identity_files()
            self.why = policies.problem(mine, error)
            if self.own is None:
                self.why = self.why or T('the firewall addresses could not be read: nothing is cut')
            self.resolved = policies.resolve(mine, entries if self.why is None else {}, groups, now,
                                             self.own if self.own is not None else cut.Matcher([]), self.depends)
            # the groups unreadable: the user rows hold their users all the same, and the line says so
            self.why = self.why or note

    def archives_of(self, cids):
        """The archives of these categories, in their order, each once: where their names are kept."""
        found = []
        for cid in cids:
            entry = self.entries.get(cid)
            if entry is not None and not entry['refused'] and entry['archive'] not in found:
                found.append(entry['archive'])
        return found

    def names_of(self, archive):
        """The names categories.py keeps for an archive, read again when its file changes; an empty set
        where there is none yet."""
        path = categories.data_path(archive)
        try:
            info = os.stat(path)
        except OSError:
            self.names.pop(archive, None)
            return frozenset()
        key = (info.st_ino, info.st_mtime, info.st_size)
        if archive not in self.names or self.names[archive][0] != key:
            try:
                with open(path, encoding='utf-8', errors='replace') as fh:
                    found = frozenset(line.strip() for line in fh if line.strip())
            except OSError:
                found = frozenset()
            self.names[archive] = (key, found)
        return self.names[archive][1]

    def blocked(self, held, name):
        """(policy uuid, the name held, its category) of the first policy holding this address whose
        categories hold the name or a name above it, or None; None where an exception covers it."""
        labels = name.split('.')
        above = ['.'.join(labels[i:]) for i in range(len(labels) - 1)]
        exceptions = set(self.conf.get('exceptions') or [])
        if any(s in exceptions for s in above):
            return None
        rows = {row['uuid']: row for row in self.conf['policies']['rows']}
        for uuid in held['policies']:
            row = rows.get(uuid)
            if row is None:
                continue
            for cid in row['categories']:
                for archive in self.archives_of([cid]):
                    names = self.names_of(archive)
                    entry = next((s for s in above if s in names), None)
                    if entry is not None:
                        return uuid, entry, cid
        return None

    def position(self):
        """(info, [(path, start)]) to read now, as ids_list.py's Watch.position() finds them."""
        st = self.state
        try:
            info = os.stat(EVE)
        except OSError:
            return None, []
        offset = st.get('offset') or 0
        if st.get('inode') == info.st_ino:
            head = st.get('head') if isinstance(st.get('head'), list) and len(st['head']) == 2 else None
            if info.st_size < offset or (offset and head and head[0] and head_of(EVE, head[0]) != head):
                return info, [(EVE, 0)]
            return info, [(EVE, offset)]
        parts = []
        old = EVE + '.0'
        try:
            if st.get('inode') is not None and os.stat(old).st_ino == st['inode'] and os.path.getsize(old) > offset:
                parts.append((old, offset))
        except OSError:
            pass
        return info, parts + [(EVE, 0)]

    def at_end(self):
        """The log taken from its end: nothing logged until now is read."""
        try:
            info = os.stat(EVE)
            self.state.update(inode=info.st_ino, offset=info.st_size, head=head_of(EVE))
        except OSError:
            self.state.update(inode=None, offset=0, head=None)

    def seen(self, event):
        """A TLS line of IPv4 counted for the page: from the firewall's own address to one beyond its
        networks - a client's connection after NAT, where Suricata listens on WAN alone, or the firewall's
        own - or from another address, a client seen as it is. Lines of the first kind and none of the
        second say that the Intrusion Detection sees the users after NAT (message())."""
        src, dst = event['src'][0], event['dst'][0]
        nat = self.state.get('nat')
        if ':' in src or self.own is None or self.nets is None or not isinstance(nat, dict):
            return
        if src not in self.own:
            nat['before'] = nat.get('before', 0) + 1
        elif dst not in self.own and dst not in self.nets:
            nat['after'] = nat.get('after', 0) + 1

    def after_nat(self):
        """Whether the TLS lines of IPv4 read since the settings changed say the users are seen after NAT."""
        nat = self.state.get('nat') if isinstance(self.state.get('nat'), dict) else {}
        return nat.get('after', 0) >= NAT_LINES and not nat.get('before')

    def once(self, now=None):
        now = time.time() if now is None else now
        self.reload(now)
        st = self.state
        summary = {'run': int(now), 'read': 0, 'matched': 0, 'cut': 0, 'connections': 0, 'refused': {}}
        mine = self.conf['policies']
        if self.root is None:
            # config.xml not read, and never yet by this run: nothing cut, and nothing forgotten
            return summary
        if not mine['on'] or not any(r['enabled'] for r in mine['rows']) or self.problem is not None:
            # off, or no server name logged: nothing read, and the log taken from its end when it is on
            if st.get('since'):
                st.update(since=None, inode=None, offset=None, head=None)
                self.changed = True
            return summary
        if not st.get('since'):
            st['since'] = now
            self.at_end()
            self.changed = True
            return summary
        held = self.resolved['addresses']
        info, parts = self.position()
        if info is None:
            summary['error'] = T('no Suricata log at %s', EVE)
            return summary
        if not held:
            if (st.get('offset') or 0) != info.st_size or st.get('inode') != info.st_ino:
                self.at_end()       # no one held: nothing to look for, the log passed over unread
            return summary
        matched, stopped = [], False
        for path, start in parts:
            at = {}
            with open(path, 'rb') as fh:
                fh.seek(start)
                for event in tls_lines(fh, at):
                    summary['read'] += 1
                    self.seen(event)
                    who = held.get(event['src'][0])
                    if who is None:
                        continue
                    if event['at'] is None or event['at'] < who['first']:
                        summary['refused']['before its mapping'] = summary['refused'].get('before its mapping', 0) + 1
                        continue
                    found = self.blocked(who, event['sni'])
                    if found is None:
                        continue
                    if len(matched) >= BUDGET:
                        stopped = True
                        break
                    matched.append((event, who, found))
            if stopped:
                if path == EVE:
                    st['inode'], st['offset'] = info.st_ino, event['offset']
                else:
                    st['offset'] = event['offset']
                st['head'] = head_of(EVE) if path == EVE else st.get('head')
                break
        if not stopped:
            st['inode'], st['offset'], st['head'] = info.st_ino, at.get('end', parts[-1][1]), head_of(EVE)
        summary['matched'] = len(matched)
        if matched:
            self.cut(matched, summary)
        return summary

    def cut(self, matched, summary):
        """The matched connections cut: their states read, those that may not be cut left out, the rest
        dropped in hardware where os-xgs-npu is installed and killed by id."""
        text = pf_states()
        if text is None:
            summary['error'] = T('pfctl could not be run')
            log('%d connection%s with a blocked server name not cut: pfctl -ss could not be read'
                % (len(matched), '' if len(matched) == 1 else 's'))
            return
        all_states = ja4_cut.states(text)
        own = self.own if self.own is not None else cut.Matcher([])
        keep = []
        for event, who, found in matched:
            # a connection to the firewall itself - its web GUI, its SSH - is never cut: no one is locked out
            if self.own is None or event['src'][0] in own or event['dst'][0] in own:
                summary['refused']['an end of the firewall'] = summary['refused'].get('an end of the firewall', 0) + 1
                continue
            keep.append(dict(event, policy=found[0], entry=found[1], category=found[2], user=who['user']))
        cuts = ja4_cut.to_cut(keep, all_states, time.time())
        groups = [(proto, ends) for sid, proto, ends, _age, _over in all_states if sid in cuts]
        dropped = drop_in_hardware(groups) if groups else None
        if dropped is not None:
            summary['dropped'] = dropped
        per_conn = {}
        for sid, event in cuts.items():
            if not kill(sid):
                continue
            summary['cut'] += 1
            key = (event['policy'], event['src'], event['dst'], event['sni'])
            per_conn.setdefault(key, [0, event])[0] += 1
        rows = {row['uuid']: row for row in self.conf['policies']['rows']}
        names = self.conf['policies']['identity']['log_names']
        totals = self.state['totals']
        for (uuid, src, dst, sni), (n, event) in per_conn.items():
            totals[uuid] = totals.get(uuid, 0) + 1
            row = rows.get(uuid) or {'description': uuid}
            log('%s: %s -> %s (%s, in %s) cut (%d state%s)%s' % (
                row['description'] or uuid, ja4_cut.fmt(src), sni, event['entry'], event['category'], n,
                '' if n == 1 else 's', (' - user %s' % event['user']) if names else ''))
        summary['connections'] = len(per_conn)
        if per_conn:
            self.changed = True

    def message(self, summary):
        """The page's line, a list of T()."""
        mine = self.conf['policies']
        if not mine['on']:
            return [T('off: nothing is cut by server name')]
        parts = [T('%s addresses held by the policies now', format(len(self.resolved['addresses']), ','))]
        if self.problem is not None:
            parts.append(self.problem)
        elif self.why is not None:
            parts.append(self.why)
        if self.problem is None and self.nat is None and self.after_nat():
            # the settings did not say it (policies.nat_problem(), on the tab): the TLS log does
            parts.append(T("the IPv4 TLS lines read come only from the firewall's own address: the Intrusion Detection sees the users after NAT, so none of their IPv4 connections is cut by server name - add the interfaces they are on to its Interfaces"))
        if summary.get('error'):
            parts.append(summary['error'])
        total = sum(v for v in self.state['totals'].values() if isinstance(v, int))
        parts.append(T('%s connections cut now, %s in all', summary.get('connections', 0), total))
        if 'dropped' in summary:
            parts.append(T('how many were dropped in hardware now is not known (the system log says why)')
                         if summary['dropped'] == ja4_cut.UNKNOWN else T('%s dropped in hardware now', summary['dropped']))
        return parts

    def save(self):
        save(STATUS, self.state)


def take(lock, wait):
    until = time.monotonic() + wait
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            if time.monotonic() >= until:
                return False
            time.sleep(0.2)


def finish(w, total):
    w.state['last'] = dict(total, message=w.message(total))
    w.save()
    return dict(total, message=english(w.state['last']['message']))


def main(argv):
    started = time.monotonic()
    if '--status' in argv:
        print(json.dumps(load(STATUS, {}).get('last', {}), sort_keys=True))
        return 0
    seconds = 0
    if '--for' in argv:
        try:
            seconds = max(0, int(argv[argv.index('--for') + 1]))
        except (IndexError, ValueError):
            seconds = 0
    try:
        if not os.path.isdir(STATE_DIR) and not policies.read(policies.config_root(CONFIG))['on']:
            # never turned on: nothing made, nothing read
            print(json.dumps({'message': english([T('off: nothing is cut by server name')])}))
            return 0
        os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
        with open(LOCK, 'a') as lock:
            if not take(lock, LOCK_WAIT if seconds else 5):
                last = load(STATUS, {}).get('last', {})
                print(json.dumps({'message': english(last.get('message') or []), 'busy': True}))
                return 0
            w = Watch()
            until = started + seconds
            total = {'read': 0, 'matched': 0, 'cut': 0, 'connections': 0, 'refused': {}}
            dropped = None
            while True:
                summary = w.once()
                for key in ('read', 'matched', 'cut', 'connections'):
                    total[key] += summary.get(key, 0)
                for key, n in summary['refused'].items():
                    total['refused'][key] = total['refused'].get(key, 0) + n
                if 'error' in summary:
                    total['error'] = summary['error']
                if 'dropped' in summary:
                    known = ja4_cut.UNKNOWN not in (dropped, summary['dropped'])
                    dropped = (dropped or 0) + summary['dropped'] if known else ja4_cut.UNKNOWN
                if w.changed:
                    w.save()
                    w.changed = False
                # off: the next minute's run looks again. On with no server name logged yet - the Intrusion
                # Detection off, or its TLS log without the name - the run goes on watching the settings, so the
                # reading begins within EVERY seconds of their change rather than at the next minute's run: a
                # connection opened between the two has its one TLS line logged before, and would never be cut
                if seconds and not w.conf['policies']['on']:
                    break
                if time.monotonic() + EVERY > until:
                    break
                time.sleep(EVERY)
            if dropped is not None:
                total['dropped'] = dropped
            total['run'] = summary['run']
            print(json.dumps(finish(w, total), sort_keys=True))
    except Exception as e:      # never fail the caller: cron or the page
        log('stopped: %s' % e)
        print(json.dumps({'message': 'stopped: %s' % e}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
