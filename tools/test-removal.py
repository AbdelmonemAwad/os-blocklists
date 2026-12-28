#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-blocklists (https://github.com/AbdelmonemAwad/os-blocklists). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""The pf tables a removal takes out, by the config.xml it finds.

install/uninstall.sh and pkg/post-deinstall.sh take out the pf table of an alias of the plugin's that is gone from
Firewall: Aliases, and leave the table of one that is still there. config.xml says which. OPNsense saves that file
in place - emptied first, written when the new text is built - and read then it would name no alias, and the
tables of all of them would be taken out: it is given 5 seconds to have its end. The lines are taken from each
script and run on a config.xml here, with pfctl and sleep stood in for.

    python3 tools/test-removal.py"""
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEPT = 'blocklists_feodo'         # its alias is in config.xml, and no rule uses it
GONE = 'blocklists_tor'           # its alias is gone, and no rule uses it
HELD = 'blocklists_countries'     # its alias is gone, and pf still holds a rule with it

failures = checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


def config(*names):
    """config.xml with an alias of the owner's and those named."""
    return ('<opnsense><OPNsense><Firewall><Alias><aliases>%s</aliases></Alias></Firewall></OPNsense></opnsense>\n'
            % ''.join('<alias><name>%s</name></alias>' % name for name in ('office',) + names))


def lines(script):
    """The script's own lines about the tables, to the end of their loop."""
    with open(os.path.join(ROOT, script), encoding='utf-8') as handle:
        text = handle.read()
    start = min(at for at in (text.find('for second in '), text.find('/sbin/pfctl -s Tables')) if at >= 0)
    return text[start:text.index('\ndone\n', text.index('/sbin/pfctl -t "${table}" -T ', start)) + 6]


def write(path, text, mode=0o644):
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(text)
    os.chmod(path, mode)


def removal(script, now, later=None, seconds=0, more=()):
    """[what it did, in order] - a second waited, a table taken out - with config.xml holding `now`, and `later` once so
    many seconds have been waited."""
    with tempfile.TemporaryDirectory() as tmp:
        conf, calls = os.path.join(tmp, 'config.xml'), os.path.join(tmp, 'calls')
        write(conf, now)
        write(calls, '')
        if later is not None:
            write('%s.%d' % (conf, seconds), later)
        write(os.path.join(tmp, 'tables'), ''.join('%s\t%s\n' % table for table in TABLES + more))
        write(os.path.join(tmp, 'pfctl'), '#!/bin/sh\ncase "$*" in "-s Tables") cut -f 2 %s ;; *) echo "pfctl $*" >> %s ;; esac\n'
              % (os.path.join(tmp, 'tables'), calls), 0o755)
        write(os.path.join(tmp, 'sleep'), '#!/bin/sh\necho "sleep $*" >> %s\nlater=%s.$(grep -c "^sleep " %s)\n'
                                          '[ ! -f "$later" ] || mv "$later" %s\n' % (calls, conf, calls, conf), 0o755)
        text = lines(script).replace('/sbin/pfctl', tmp + '/pfctl').replace('/conf/config.xml', conf)
        subprocess.run(['sh', '-c', text], env=dict(os.environ, PATH=tmp + os.pathsep + os.environ['PATH']), timeout=60)
        with open(calls, encoding='utf-8') as handle:
            return [re.sub(r'^pfctl -t (\S+) -T kill$', r'\1 taken out', line) for line in handle.read().splitlines()]


TABLES = (('-pa----', KEPT), ('-pa----', GONE), ('-pa-r--', 'bogons'))
OUT = '%s taken out'

for script in ('install/uninstall.sh', 'pkg/post-deinstall.sh'):
    check('%s: the table of an alias gone taken out, that of one still there left' % script,
          removal(script, config(KEPT)), [OUT % GONE])
    check('%s: and that of one gone while pf still holds a rule with it: its addresses go at once' % script,
          removal(script, config(KEPT), more=(('-pa-r--', HELD),)), [OUT % GONE, OUT % HELD])
    check('%s, config.xml empty as it looks, whole 2 seconds later: waited for, then the same' % script,
          removal(script, '', config(KEPT), 2), ['sleep 1'] * 2 + [OUT % GONE])
    check('%s, config.xml half written: waited for too' % script,
          removal(script, config(KEPT)[:60], config(KEPT), 1), ['sleep 1', OUT % GONE])
    check('%s, config.xml without its end: 5 seconds waited, no table taken out' % script,
          removal(script, ''), ['sleep 1'] * 5)

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
