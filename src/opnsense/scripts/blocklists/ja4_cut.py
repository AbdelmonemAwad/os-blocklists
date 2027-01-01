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
"""Cut the TLS connections whose client presents a listed JA4 fingerprint.

JA4 is a fingerprint of a TLS ClientHello - the versions, ciphers, extensions and protocols a client
offers - so it names the software that opened a connection rather than the address it went to: a
program that changes its server every hour keeps the ClientHello it was built with. OPNsense's
Intrusion Detection (Suricata) writes one for every TLS connection it sees once its TLS log carries
the JA4 field (Services: Intrusion Detection: Administration, advanced mode: "Enable eve TLS logging",
and "ja4" in "Eve TLS custom logging"); IDS mode, which only listens, is enough. Block Lists names
the fingerprints to cut (general.ja4): for each connection the log shows with one of them, every pf
state of that connection is killed by id, and on a Sophos XGS the coprocessor lets go of it with its
state.

It came from os-xgs-npu's scripts/xgs/ja4_cut.py on 2026-10-22. That one still runs where os-xgs-npu
is installed, for the fingerprints XGS: Settings names (general.cut_ja4); a fingerprint named there
is left to it here, so no connection is cut twice.

The ClientHello is a connection's first data, and the flow maker puts a connection into hardware
after it, so the log has the fingerprint of a connection however fast it then runs - measured in
os-xgs-npu's docs/measurements/ja4-cut-2026-10-19.md.

    ja4_cut.py              read what the log gained since the last run, cut, print a JSON summary
                            (the page's Apply)
    ja4_cut.py --for 58     the same every 2 seconds for 58 seconds (cron, every minute), so a
                            connection is cut within seconds of its ClientHello
    ja4_cut.py --status     print the last run's record
    ja4_cut.py --seen       the fingerprints in the log's last 64 MB, the most frequent first, each
                            with the last connection that presented it - to find the one to list

A fingerprint newly listed is looked for in the whole log since it was last rotated, so listing one
cuts what is already open with it. A state is cut only when pf made it no later than the log line
that names its connection, so a later connection that happens to reuse the same ports is never taken
for it. Never fails its caller; what it could not do is in the summary and in the system log.

The log is read a line at a time and only what is looked for is kept (2026-10-29): every TLS line of
it was held in memory before anything was looked at, so a log of a week of TLS was held whole - by
--seen at every press of the page's button, and by the search for a fingerprint just listed.

Cut in hardware too (2026-11-16): where os-xgs-npu is installed, its hwdrop.drop_ends() is called
before the pf states are killed, once a reading with the ends of every state being cut, each state's
apart and with its protocol, as its own ja4_cut.py does - with XGS: Settings "Cut in hardware" on,
the coprocessor drops those connections at once, both ways. It returns how many it dropped, 0 with
the setting off or no driver table, and the count is in the summary and the system log. Without
os-xgs-npu nothing changes. See hwdrop(). The step has HW_DEADLINE seconds, in a thread of its
own, and then the pf cut goes on whatever it is doing (within(), since 2026-11-17); its count is
then "unknown", and so is the run's total.
"""
import fcntl
import importlib.util
import ipaddress
import json
import os
import re
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_xml                                                        # noqa: E402
from texts import T, english                                             # noqa: E402

CONFIG = '/conf/config.xml'
UNREAD = T('config.xml could not be read')  # settings()'s problem: what is listed is not known
EVE = '/var/log/suricata/eve.json'
STATE_DIR = '/var/db/os-blocklists/ja4'
STATUS = os.path.join(STATE_DIR, 'status.json')
LOCK = os.path.join(STATE_DIR, 'lock')
PFCTL = '/sbin/pfctl'
TAG = 'blocklists-ja4'
EVERY = 2           # seconds between two readings of the log in --for
SLACK = 5           # seconds a state may be younger than its log line: Suricata stamps the packet
SEEN_TAIL = 64 * 1024 * 1024    # bytes of the log --seen reads, back from its end
HWDROP = '/usr/local/opnsense/scripts/xgs/hwdrop.py'    # os-xgs-npu's, where it is installed

# protocol, TLS version, SNI or not, cipher and extension counts, the ALPN's first and last character;
# then the two truncated hashes - https://github.com/FoxIO-LLC/ja4. The protocol is t, TLS over TCP,
# only (2026-10-29): the IDS's tls lines are all this reads, and a QUIC (q) or DTLS (d) client's
# fingerprint is not among them - one was taken, and never matched. The model's mask takes t only.
JA4 = re.compile(r'^t[0-9a-z]{2}[di][0-9]{4}[0-9A-Za-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$')


def log(message):
    try:
        subprocess.run(['/usr/bin/logger', '-t', TAG, '-p', 'daemon.notice', message], timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass


_hwdrop = {}


def hwdrop(path=None):
    """os-xgs-npu's hwdrop module, loaded from its installed place and not copied, once a process; None
    when it is not there or does not load. Loaded only when a reading has something to cut, so after
    everything this imports: hwdrop puts its own folder first on the module search path to import its
    flows.py, where a later `import status` would find os-xgs-npu's status.py - the path is put back as
    it was once it has loaded. Its functions need root, as cron and configd run this."""
    path = path or HWDROP
    if path in _hwdrop:
        return _hwdrop[path]
    module = None
    if os.path.isfile(path):
        saved = list(sys.path)
        try:
            spec = importlib.util.spec_from_file_location('xgs_hwdrop', path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except Exception as e:
            log(f'os-xgs-npu\'s hwdrop.py could not be loaded, nothing dropped in hardware: {e}')
            module = None
        finally:
            sys.path[:] = saved
    _hwdrop[path] = module
    return module


HW_DEADLINE = 5             # seconds the hardware step may take; then the pf cut goes on without it
UNKNOWN = 'unknown'         # how many a hardware step dropped, when it was left at its deadline
_left = []                  # the hardware steps left at their deadline, while they still run


class HardwareLate(Exception):
    """The hardware step's time is up: raised to within()'s caller at the deadline, and in the step
    itself at its next `in` test (Until), which ends it there."""


class HardwareBusy(HardwareLate):
    """A hardware step left at its deadline still runs: no second one is started beside it."""


class Until:
    """A collection whose `in` test is `inner`'s until `stop` is set, and raises HardwareLate after.
    os-xgs-npu's hwdrop asks it once for each connection of the flow table, between two calls of the
    driver, and lets HardwareLate through: a step left at its deadline writes no verdict after it and
    ends at its next connection - hwdrop's paging generator closed on the way out, whose `finally`
    puts the page place it shares with the other readers back to 0 and lets the flow-table lock go."""

    def __init__(self, inner, stop):
        self.inner, self.stop = inner, stop

    def __contains__(self, item):
        if self.stop.is_set():
            raise HardwareLate()
        return item in self.inner

    def __iter__(self):
        return iter(self.inner)

    def __len__(self):
        return len(self.inner)


def within(seconds, what, *args):
    """what(stop, *args) in a thread of its own, waited for `seconds` and no longer: its result, or a
    RuntimeError with the text of what it raised; HardwareLate at the deadline, `stop` set for it.
    The thread is a daemon: left at its deadline it ends at its next Until test, at the end of the
    driver call it is in, or with the process, which it never holds up - and as long as it runs no
    other is started (HardwareBusy), so a reading of --for's minute never adds a second one beside
    it. With the process goes the flow-table lock it may hold (a lock of the open file, which a child
    does not inherit); a sysctl still running in the driver ends on its own, its parent gone; and the
    shared page place is left where it was, should the step have been between two pages - os-xgs-npu's
    readers each write the place before every page they read, so only a walk of the sysctl tree that
    prints the page sees a page then, until the next reading puts it back to 0.

    Until 2026-11-17 a real-time timer raised HardwareLate in the main thread, and the deadline was
    not one: the timer fired in hwdrop's paging, whose `finally` ran another sysctl of up to 10 s, and
    in a sysctl call subprocess.run kills its child on any exception and then waits for it with no
    limit - one stuck in the driver held the pf cut and this script's lock. A timer that fired as the
    step returned raised after the call, or left the handler installed."""
    _left[:] = [t for t in _left if t.is_alive()]
    if _left:
        raise HardwareBusy()
    stop = threading.Event()
    done = {}

    def step():
        try:
            done['value'] = what(stop, *args)
        except HardwareLate:
            pass                # stopped at its deadline: the caller has gone on
        except Exception as e:  # only its text: what it held is let go here, in this thread
            done['error'] = f'{type(e).__name__}: {e}'

    worker = threading.Thread(target=step, name='blocklists-hwdrop', daemon=True)
    worker.start()
    worker.join(seconds)
    if worker.is_alive():
        stop.set()
        _left.append(worker)
        raise HardwareLate()
    if 'error' in done:
        raise RuntimeError(done['error'])
    return done.get('value')


def drop_in_hardware(groups):
    """Connections both of whose ends are in one group - (protocol, ends) of one state being cut -
    dropped on the coprocessor, by os-xgs-npu's hwdrop: how many; UNKNOWN when the step was left at
    its deadline or failed, as some may have been dropped by then (until 2026-11-17 that was said as
    0); None without os-xgs-npu. One call, which reads the whole flow table."""
    hw = hwdrop()
    if hw is None:
        return None
    try:
        n = int(within(HW_DEADLINE, lambda stop: hw.drop_ends([(proto, Until(ends, stop))
                                                              for proto, ends in groups])) or 0)
    except HardwareBusy:
        log('dropping in hardware: a step left at its deadline still runs, none started beside it; '
            'how many were dropped is not known, the pf cut goes on')
        return UNKNOWN
    except HardwareLate:
        log(f'dropping in hardware took more than {HW_DEADLINE} s: left there, how many were dropped is '
            'not known, the pf cut goes on')
        return UNKNOWN
    except Exception as e:      # it says it never raises; a cut is not stopped by it if it does
        log(f'dropping in hardware failed, how many were dropped is not known: {e}')
        return UNKNOWN
    log(f"{n} connection{'' if n == 1 else 's'} dropped in hardware")
    return n


def dropped_said(n):
    """The hardware step's count as the summary's line says it, a T()."""
    if n == UNKNOWN:
        return T('how many were dropped in hardware now is not known (the system log says why)')
    return T('%s dropped in hardware now', n)


def settings():
    """(the fingerprints listed, what is wrong with the IDS's TLS log for this - a T() or None -, entries
    not read, whether Block Lists is on)."""
    try:
        root = config_xml.root(CONFIG)
    except (OSError, ET.ParseError):
        return [], UNREAD, [], False
    listed, bad = [], []
    if (root.findtext('OPNsense/BlockLists/general/enabled') or '1') != '1':
        return [], None, [], False
    project = set(re.split(r'[\s,]+', root.findtext('OPNsense/XGS/general/cut_ja4') or ''))
    for item in re.split(r'[\s,]+', root.findtext('OPNsense/BlockLists/general/ja4') or ''):
        if item in project:
            continue
        if not item:
            continue
        if JA4.match(item):
            if item not in listed:
                listed.append(item)
        else:
            bad.append(item)
    ids = root.find('OPNsense/IDS/general')
    problem = None
    if ids is None or (ids.findtext('enabled') or '0') != '1':
        problem = T('Intrusion Detection is off')
    elif (ids.findtext('eveLog/tls/enable') or '0') != '1':
        problem = T('the Intrusion Detection does not log TLS')
    elif 'ja4' not in (ids.findtext('eveLog/tls/custom') or '').split(','):
        problem = T("the Intrusion Detection's TLS log has no JA4")
    return listed, problem, bad, True


def stamp(text):
    """Suricata's timestamp, 2026-10-19T03:03:00.641496+0000, as seconds since the epoch."""
    try:
        return datetime.strptime(text, '%Y-%m-%dT%H:%M:%S.%f%z').timestamp()
    except (TypeError, ValueError):
        return None


def eve_lines(fh, at, needles):
    """(offset, line) for every whole line of the log from fh's position that holds each of `needles`
    (bytes, looked for before a line is parsed), one at a time - a generator, so the caller keeps what
    it looks for and nothing else. at['end'] follows the offset of the next whole line; a last line not
    yet ended is left for the next reading. Its TLS lines are this script's; the alerts the IPS logged
    as blocked are ids_list.py's (2026-11-19)."""
    pos = fh.tell()
    at['end'] = pos
    for raw in iter(fh.readline, b''):
        if not raw.endswith(b'\n'):
            break
        start, pos = pos, pos + len(raw)
        at['end'] = pos
        if all(needle in raw for needle in needles):
            yield start, raw


def tls_events(fh, at):
    """Every TLS line with a JA4 from fh's position, as an event, one at a time (eve_lines())."""
    for start, raw in eve_lines(fh, at, (b'"event_type":"tls"', b'"ja4"')):
        try:
            ev = json.loads(raw)
            event = {
                'ja4': ev['tls']['ja4'], 'at': stamp(ev.get('timestamp')),
                'proto': str(ev.get('proto', '')).lower(),
                'src': (str(ipaddress.ip_address(ev['src_ip'])), int(ev['src_port'])),
                'dst': (str(ipaddress.ip_address(ev['dest_ip'])), int(ev['dest_port'])),
                'offset': start,
            }
        except (ValueError, KeyError, TypeError):
            continue
        yield event


ENDPOINT_V6 = re.compile(r'^([0-9A-Fa-f:.]+)\[(\d+)\]$')
AGE = re.compile(r'\bage (\d+):(\d{2}):(\d{2})\b')
# both halves of a TCP state in one of these: the connection is over, and pf only waits out its end
OVER = {'FIN_WAIT_2', 'TIME_WAIT', 'CLOSED'}


def endpoint(tok):
    """(address, port) from a `pfctl -ss` token: IPv4 address:port, IPv6 address[port]."""
    tok = tok.strip('()')
    m = ENDPOINT_V6.match(tok)
    if m:
        addr, port = m.group(1), m.group(2)
    elif tok.count(':') == 1 and '.' in tok:
        addr, port = tok.split(':', 1)
    else:
        return None
    try:
        return str(ipaddress.ip_address(addr)), int(port)
    except ValueError:
        return None


def states(text):
    """[(id, protocol, {(address, port)}, age in seconds or None, over)] from `pfctl -ss -vv`: both
    ends, and the one a translated state was translated from; over when the connection has ended."""
    out, cur = [], None
    for line in text.splitlines():
        if line and not line[0].isspace():
            words = line.split()
            ends = {e for e in (endpoint(t) for t in words[2:]) if e}
            halves = words[-1].split(':') if words else []
            cur = {'proto': words[1] if len(words) > 1 else '', 'ends': ends, 'age': None,
                   'over': bool(halves) and all(h in OVER for h in halves)}
            continue
        if cur is None:
            continue
        m = AGE.search(line)
        if m:
            cur['age'] = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3))
        m = re.match(r'\s+id: ([0-9a-f]+)', line)
        if m:
            out.append((m.group(1), cur['proto'], cur['ends'], cur['age'], cur['over']))
            cur = None
    return out


def to_cut(events, all_states, now):
    """{state id: event}: the states of the connections the events name, made no later than the event
    and not yet over - a connection that has ended is not one cut."""
    out = {}
    for sid, proto, ends, age, over in all_states:
        if over:
            continue
        for ev in events:
            if ev['proto'] and proto != ev['proto']:
                continue
            if ev['src'] not in ends or ev['dst'] not in ends:
                continue
            if age is not None and ev['at'] is not None and now - age > ev['at'] + SLACK:
                continue    # made after the line: a later connection on the same ports
            out[sid] = ev
            break
    return out


def load(path, default):
    try:
        with open(path, encoding='utf-8') as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def save(path, data):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as fh:
        json.dump(data, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


class Watch:
    """One reading of the log at a time, with where the last one stopped kept in memory and saved
    when something was cut and at the end - not every two seconds."""

    def __init__(self):
        self.status = load(STATUS, {})
        self.config_mtime = None
        self.listed, self.problem, self.bad, self.on = [], None, [], False

    def reload(self):
        try:
            m = os.stat(CONFIG).st_mtime
        except OSError:
            m = None
        if m != self.config_mtime:
            read = settings()
            if read[1] == UNREAD and self.config_mtime is not None:
                return      # what was read last stands, and it is asked again at the next reading
            self.config_mtime = m
            self.listed, self.problem, self.bad, self.on = read

    def once(self):
        self.reload()
        st = self.status
        listed = self.listed
        before = set(st.get('listed', []))
        summary = {'run': int(time.time()), 'listed': len(listed), 'read': 0, 'matched': 0, 'cut': 0}
        if self.problem == UNREAD:
            return summary      # nothing cut, and nothing forgotten: the log's place, what was looked for in it
        if not listed:
            st['listed'] = []
            return summary
        fresh = [f for f in listed if f not in before]
        try:
            info = os.stat(EVE)
        except OSError:
            summary['error'] = T('no Suricata log at %s', EVE)
            return summary
        same_file = st.get('inode') == info.st_ino and st.get('offset', 0) <= info.st_size
        known = st.get('offset', 0) if same_file else 0
        start = 0 if fresh else known
        if start >= info.st_size:
            st['listed'] = listed
            return summary
        want = set(listed)
        matched, at = [], {}
        with open(EVE, 'rb') as fh:
            fh.seek(start)
            for e in tls_events(fh, at):
                summary['read'] += 1
                if e['ja4'] in want and (e['ja4'] in fresh or e['offset'] >= known):
                    matched.append(e)
        summary['matched'] = len(matched)
        st.update({'inode': info.st_ino, 'offset': at['end'], 'listed': listed})
        if not matched:
            return summary
        try:
            r = subprocess.run([PFCTL, '-ss', '-vv'], capture_output=True, text=True, timeout=120)
            text = r.stdout if r.returncode == 0 else None
        except (OSError, subprocess.SubprocessError):
            text = None
        if text is None:
            summary['error'] = T('the open connections could not be read: nothing is cut')
            log(f"{len(matched)} connection{'' if len(matched) == 1 else 's'} with a listed fingerprint "
                "not cut: pfctl -ss could not be read")
            return summary
        all_states = states(text)
        cuts = to_cut(matched, all_states, time.time())
        # on the coprocessor first, where os-xgs-npu is installed: each state's ends apart, with its
        # protocol, as os-xgs-npu's ja4_cut.py gives them
        groups = [(proto, ends) for sid, proto, ends, _age, _over in all_states if sid in cuts]
        dropped = drop_in_hardware(groups) if groups else None
        if dropped is not None:
            summary['dropped'] = dropped
        per_conn = {}
        totals = st.setdefault('totals', {})
        for sid, ev in cuts.items():
            r = subprocess.run([PFCTL, '-k', 'id', '-k', sid], capture_output=True, timeout=30)
            if r.returncode != 0:
                continue
            summary['cut'] += 1
            key = (ev['ja4'], ev['src'], ev['dst'])
            per_conn[key] = per_conn.get(key, 0) + 1
        for (fp, src, dst), n in per_conn.items():
            totals[fp] = totals.get(fp, 0) + 1
            log(f"{fp}: {fmt(src)} -> {fmt(dst)} cut ({n} state{'' if n == 1 else 's'})")
        summary['connections'] = len(per_conn)
        if per_conn:
            self.save()
        return summary

    def said(self, summary):
        """The page's line, a list of T()."""
        if 'error' in summary:
            parts = [summary['error']]
        elif not self.listed:
            parts = [T('no fingerprint listed')]
        else:
            parts = [T('fingerprints listed: %s', len(self.listed)),
                     T('%s connections cut now, %s in all', summary.get('connections', 0),
                       sum(self.status.get('totals', {}).get(f, 0) for f in self.listed))]
        if 'dropped' in summary:
            parts.append(dropped_said(summary['dropped']))
        if self.listed and self.problem:
            parts.append(self.problem)
        if self.bad:
            parts.append(T('not a JA4 fingerprint: %s', ', '.join(self.bad[:3])))
        return parts

    def message(self, summary):
        """The same as English, for the command line."""
        return 'cut by TLS fingerprint: ' + english(self.said(summary))

    def save(self):
        save(STATUS, self.status)


def fmt(end):
    addr, port = end
    return f'[{addr}]:{port}' if ':' in addr else f'{addr}:{port}'


def seen(limit=50, tail=SEEN_TAIL):
    """The fingerprints in the log's last `tail` bytes, the most frequent first: the ones looked for are
    recent, and a log of a week is more than the page's request should read."""
    counts, last = {}, {}
    try:
        with open(EVE, 'rb') as fh:
            size = os.fstat(fh.fileno()).st_size
            if size > tail:
                fh.seek(size - tail)
                fh.readline()       # the rest of the line the seek fell into
            for e in tls_events(fh, {}):
                counts[e['ja4']] = counts.get(e['ja4'], 0) + 1
                last[e['ja4']] = e
    except OSError:
        return {'message': 'no Suricata log at ' + EVE, 'seen': []}
    rows = sorted(counts, key=lambda f: (-counts[f], f))[:limit]
    return {'seen': [{'ja4': f, 'connections': counts[f], 'last': f"{fmt(last[f]['src'])} -> {fmt(last[f]['dst'])}"}
                     for f in rows]}


def main(argv):
    if '--status' in argv:
        print(json.dumps(load(STATUS, {}), sort_keys=True))
        return 0
    if '--seen' in argv:
        print(json.dumps(seen(), indent=1))
        return 0
    seconds = 0
    if '--for' in argv:
        try:
            seconds = max(0, int(argv[argv.index('--for') + 1]))
        except (IndexError, ValueError):
            seconds = 0
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        lock = open(LOCK, 'w')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            # the minute's watcher is reading: it takes a changed list within two seconds
            last = load(STATUS, {}).get('last', {})
            print(json.dumps({'message': last.get('message', 'cut by TLS fingerprint: watched every two seconds'),
                              'cut': 0}))
            return 0
        w = Watch()
        until = time.monotonic() + seconds
        cut = conns = 0
        dropped = None
        while True:
            summary = w.once()
            cut += summary['cut']
            conns += summary.get('connections', 0)
            if 'dropped' in summary:
                # one reading's count not known, the minute's is not either
                known = UNKNOWN not in (dropped, summary['dropped'])
                dropped = (dropped or 0) + summary['dropped'] if known else UNKNOWN
            # Off, or the IDS not logging JA4: the next minute's run looks again. Nothing listed is no
            # reason to stop (2026-10-29): the minute's watch stopped then, and a fingerprint listed
            # during the minute waited for the next one - the page's own run found the lock free but
            # read once and left. With nothing listed, once() only looks at config.xml's time.
            if seconds and (not w.on or w.problem):
                break
            if time.monotonic() + EVERY > until:
                break
            time.sleep(EVERY)
        summary['cut'], summary['connections'] = cut, conns
        if dropped is not None:
            summary['dropped'] = dropped
        summary['said'] = w.said(summary)
        summary['message'] = w.message(summary)
        w.status['last'] = summary
        w.save()
        print(json.dumps(summary, sort_keys=True))
    except Exception as e:      # never fail the caller: cron or the settings page
        log(f'stopped: {e}')
        print(json.dumps({'message': f'cut by TLS fingerprint: stopped - {e}', 'cut': 0}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
