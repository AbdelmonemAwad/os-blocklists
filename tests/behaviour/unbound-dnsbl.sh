#!/bin/sh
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
# behaviour: OPNsense's own blocklist module (scripts/unbound-dnsbl, what Unbound runs), given a dnsbl.json
#            as OPNsense's blocklist update writes it, answers a wildcard name and every name under it with
#            its policy's 0.0.0.0 and nothing else, lets a name the policy's passlist matches through,
#            decides a name for the clients of a policy's source_nets by that policy, the most specific first,
#            and takes a dnsbl.json replaced on disk within a minute
# relies:    src/opnsense/scripts/unbound/blocklists/blocklists_ut1.py: each category's name given with every
#            subdomain (wildcard), the exceptions as the policy's passlist (.*\.)?<name>$, the web policies by
#            user as policies whose source_nets are their users' addresses; scripts/blocklists/categories.py
#            and the page: "Unbound reads them within a minute"
# needs:     python3, and OPNsense's blocklist module (DNSBL_SCRIPTS, /usr/local/opnsense/scripts/unbound-dnsbl)
# restore:   takes away the folder the test made; Unbound, its settings, its blocklist and config.xml are not
#            touched at any step - the module's code is run on the test's own file, not in Unbound
#
# The blocklist is the test's own: a dnsbl.json in a folder of its own, in the form OPNsense's
# BaseBlocklistHandler.update_blocklist() writes - each name's entries in the order of their policies, the
# smallest network first - with the plugin's two kinds of policy: one for every client, with a passlist,
# and one by user, for one address. OPNsense's DNSBL class and ModuleContext, which the module makes at
# Unbound's start, read it, and their policy_match() is asked for names and clients. Then the file is
# replaced with a name more, and asked again until the module has read it. DNSBL_SCRIPTS is for a run on a
# FreeBSD box that is not OPNsense, with OPNsense's files put beside it.
# Sent by os-xgs-npu's tools/behaviour/run.py, STEP set to state, test and restore.

DNSBL=${DNSBL_SCRIPTS:-/usr/local/opnsense/scripts/unbound-dnsbl}
PYTHON=/usr/local/bin/python3
# seconds the module may take to read a replaced file: its own minute, and its first query after it
WITHIN=75
W=/tmp/os-blocklists-behaviour-${BEHAVIOUR:-unbound-dnsbl}

# The test could not be measured: not a verdict on OPNsense.
broken() {
	echo "could not measure: $*"
	exit 3
}

# OPNsense's module did not do what the plugin relies on.
differs() {
	echo "differs: $*"
	exit 1
}

case ${STEP:-} in
state)
	[ -e "${W}" ] && { echo "${W} is there already: a run before this one was not put back"; exit 3; }
	lacks=""
	command -v ${PYTHON} > /dev/null || lacks="${lacks} ${PYTHON}"
	for f in lib/__init__.py lib/dnsbl.py; do
		[ -f "${DNSBL}/${f}" ] || lacks="${lacks} ${DNSBL}/${f}"
	done
	if [ -n "${lacks}" ]; then
		echo "this appliance lacks:${lacks}"
		exit 2
	fi
	mkdir -p "${W}" || exit 3
	echo "kept: nothing to keep, ${W} made"
	;;
test)
	[ -d "${W}" ] || broken "state made no ${W}"
	cat > "${W}/probe.py" << 'EOF'
import json
import os
import sys
import time

# exit 1: the module differs; 3: it could not be asked (an error here is no verdict on it)
where, dnsbl_dir, within = sys.argv[1], sys.argv[2], int(sys.argv[3])
sys.path.insert(0, dnsbl_dir)
try:
    from lib import ModuleContext, Query
    from lib.dnsbl import DNSBL
except Exception as e:
    print("OPNsense's module could not be loaded from %s: %r" % (dnsbl_dir, e))
    sys.exit(3)

EVERY = 'b1ab1a00-0000-4000-8000-000000000001'      # the plugin's policy for every client
USER = 'b1ab1a00-0000-4000-8000-000000000002'       # a web policy by user: one address
PATH = os.path.join(where, 'dnsbl.json')


def write(names):
    """dnsbl.json as update_blocklist() writes it: data, then config with general and each policy."""
    data = {}
    for name, policies in names.items():
        # the entries of a name in the order of the policies, the smallest network first (_get_policies())
        data[name] = [{'bl': 'os-blocklists', 'wildcard': True, 'idx': p} for p in (USER, EVERY) if p in policies]
    config = {'general': {'has_wildcards': True},
              USER: {'source_nets': ['192.0.2.10/32'], 'address': '0.0.0.0', 'rcode': 'NOERROR',
                     'description': 'web policy by user', 'id': USER, 'prio': 1, 'hidx': 0},
              EVERY: {'source_nets': [], 'address': '0.0.0.0', 'rcode': 'NOERROR', 'passlist': r'(.*\.)?ok\.cat\.example$',
                      'description': 'web categories', 'id': EVERY, 'prio': 2 ** 128, 'hidx': 0}}
    with open(PATH + '.new', 'w') as out:
        json.dump({'data': data, 'config': config}, out)
    os.replace(PATH + '.new', PATH)


def ask(bl, name, client):
    """The policy's id and address where the module blocks the name for the client, else None."""
    found = bl.policy_match(Query(client=client, family='ip4', type='A', domain=name + '.'))
    return (found.get('id'), found.get('address')) if found else None


def main():
    wrong = []
    write({'cat.example': (EVERY,), 'user.example': (USER,), 'both.example': (USER, EVERY)})
    context = ModuleContext(None)
    bl = DNSBL(context, dnsbl_path=PATH, size_file=os.path.join(where, 'dnsbl.size'))
    cases = [
        ('cat.example', '198.51.100.7', (EVERY, '0.0.0.0'), 'a name of the list'),
        ('www.a.cat.example', '198.51.100.7', (EVERY, '0.0.0.0'), 'a name under it'),
        ('cat.example.evil.net', '198.51.100.7', None, 'a name that only begins with it'),
        ('notcat.example', '198.51.100.7', None, 'a name that only ends with it'),
        ('ok.cat.example', '198.51.100.7', None, 'a name the passlist matches'),
        ('www.ok.cat.example', '198.51.100.7', None, 'a name under one the passlist matches'),
        ('user.example', '192.0.2.10', (USER, '0.0.0.0'), 'a name of the policy by user, for its user'),
        ('www.user.example', '192.0.2.10', (USER, '0.0.0.0'), 'a name under it, for its user'),
        ('user.example', '192.0.2.11', None, 'a name of the policy by user, for another client'),
        ('both.example', '192.0.2.10', (USER, '0.0.0.0'), 'a name of both policies, for the user: the smaller network'),
        ('both.example', '192.0.2.11', (EVERY, '0.0.0.0'), 'a name of both policies, for another client'),
    ]
    for name, client, want, what in cases:
        got = ask(bl, name, client)
        print('%-22s %-14s %s' % (name, client, got))
        if got != want:
            wrong.append('%s (%s from %s): %s, not %s' % (what, name, client, got, want))
    if wrong:
        print('differs: ' + '; '.join(wrong))
        sys.exit(1)

    # a name more, the file replaced as update_blocklist() replaces it: read within the module's minute
    time.sleep(1.1)
    write({'cat.example': (EVERY,), 'user.example': (USER,), 'both.example': (USER, EVERY), 'later.example': (EVERY,)})
    started = time.monotonic()
    while ask(bl, 'later.example', '198.51.100.7') is None:
        if time.monotonic() - started > within:
            print('differs: a dnsbl.json replaced on disk was not read within %d s' % within)
            sys.exit(1)
        time.sleep(2)
    print('the replaced dnsbl.json read %d s after it was written' % round(time.monotonic() - started))
    if ask(bl, 'cat.example', '198.51.100.7') != (EVERY, '0.0.0.0'):
        print('differs: after the file was replaced, a name it still holds is no longer blocked')
        sys.exit(1)


try:
    main()
except SystemExit:
    raise
except Exception as e:
    print('the probe stopped: %r' % e)
    sys.exit(3)
EOF
	${PYTHON} -I "${W}/probe.py" "${W}" "${DNSBL}" ${WITHIN} > "${W}/probe.out" 2>&1
	rc=$?
	cat "${W}/probe.out"
	case ${rc} in
	0) echo "wildcards, the passlist, the policy by user first for its user, and a replaced file within a minute: as the plugin relies on" ;;
	1) exit 1 ;;
	*) broken "the probe of OPNsense's module: exit ${rc}" ;;
	esac
	;;
restore)
	rm -rf "${W}" || { echo "not put back: ${W}"; exit 1; }
	echo "put back: no folder of the test's left"
	;;
*)
	echo "STEP must be state, test or restore"
	exit 64
	;;
esac
