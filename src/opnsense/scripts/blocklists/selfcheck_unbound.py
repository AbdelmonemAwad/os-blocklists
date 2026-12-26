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
"""The self-check's look at OPNsense's Unbound blocklist (2026-12-01): selfcheck.py runs this in a process
of its own and reads its answer, one JSON object, {"reason": ""} where all is well, else why not.

    selfcheck_unbound.py [folder]   folder: where OPNsense's blocklists package is (FOLDER)

The web categories reach Unbound through a handler of OPNsense's own blocklist update (configctl unbound
dnsbl): blocklists_ut1.py, in OPNsense's folder of handlers, which OPNsense imports with every other and
whose policies and names it merges into dnsbl.json. Where that no longer fits, the update fails for every
list of the owner's too. So this runs OPNsense's own merge over the handler, as the update would:

  - OPNsense's package loads, with BaseBlocklistHandler and BlocklistParser, and the handler is a subclass
    of that base, as OPNsense finds its handlers (BlocklistParser._register_handlers());
  - the handler, given one category and the users of one - files of its own in a temporary folder, never
    the plugin's - gives its policies and its name, and OPNsense's merge takes them
    (BlocklistParser._get_policies() and _get_blocklists(), which write nothing): the policy for every
    client and the users' policy, and the name held by both, as a wildcard.

Read only: dnsbl.json is not written and Unbound is not asked. The name is example.org and the user's
address 192.0.2.1, both kept for documentation (RFC 2606, RFC 5737). The handler's safe mode is not read
here: this looks at what it would give. Switched off, the handler's class is no handler OPNsense takes
(its base a plain class); PROBE in the environment gives this the class OPNsense would take where the web
categories are on, so a later check can find it right again and switch them back on.

Prints one JSON object: {"reason": '' or why not}, and "short" beside it where this ran short of something -
memory, room, a library - and so says nothing of OPNsense (selfcheck_core.shortage()).
"""
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
FOLDER = '/usr/local/opnsense/scripts/unbound'
ARCHIVE = 'selfcheck'
NAME = 'example.org'
USER = '192.0.2.1/32'
PROBE = 'OS_BLOCKLISTS_SELFCHECK_PROBE'     # blocklists_ut1.PROBE


def shortage(e):
    """Whether an exception is this process running short of something, as the self-check tells one. The plugin's
    folder is on the module search path for this import alone: OPNsense's package is loaded without it."""
    sys.path.insert(0, HERE)
    try:
        import selfcheck_core
        return selfcheck_core.shortage(e)
    finally:
        sys.path.remove(HERE)


def probe(folder):
    """'' where OPNsense's merge takes the handler's policies and names as it should, else why not. A shortage is
    raised."""
    sys.path.insert(0, folder)
    os.environ[PROBE] = '1'
    try:
        from blocklists import BaseBlocklistHandler, BlocklistParser
        from blocklists import blocklists_ut1 as ut1
    except Exception as e:
        if shortage(e):
            raise
        return "OPNsense's blocklist package or the handler not loaded: %s" % e
    handler_class = getattr(ut1, 'UT1BlocklistHandler', None)
    if not (isinstance(handler_class, type) and issubclass(handler_class, BaseBlocklistHandler)):
        return "the handler is not a BaseBlocklistHandler of OPNsense's: OPNsense does not take it"
    for method in ('_register_handlers', '_get_policies', '_get_blocklists'):
        if not callable(getattr(BlocklistParser, method, None)):
            return 'BlocklistParser.%s() not there' % method
    tmp = tempfile.mkdtemp(prefix='blocklists-selfcheck-')
    try:
        active = os.path.join(tmp, 'unbound.json')
        with open(active, 'w', encoding='utf-8') as handle:
            json.dump({'categories': {ARCHIVE: ARCHIVE}, 'exceptions': [],
                       'users': {ARCHIVE: {'categories': [ARCHIVE], 'nets': {'4': [USER], '6': []}}}}, handle)
        with open(os.path.join(tmp, ARCHIVE + '.domains'), 'w', encoding='utf-8') as handle:
            handle.write(NAME + '\n')
        ut1.ACTIVE, ut1.DATA, ut1.SAFEMODE = active, tmp, ''
        ut1.log = lambda priority, message: None
        parser = BlocklistParser.__new__(BlocklistParser)
        parser.handlers = [handler_class()]
        policies = parser._get_policies()
        merged = parser._get_blocklists()
    except Exception as e:
        if shortage(e):
            raise
        return "OPNsense's merge stopped on the handler: %s: %s" % (type(e).__name__, e)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    wanted = {ut1.POLICY, ut1.users_policy(ARCHIVE, '4')}
    if not wanted <= set(policies or {}):
        return "OPNsense's merge did not take the handler's policies"
    held = (merged or {}).get(NAME)
    if not isinstance(held, dict) or set(held) != wanted:
        return "OPNsense's merge did not hold the handler's name for its policies"
    if not all(isinstance(item, dict) and item.get('wildcard') for items in held.values() for item in items):
        return "OPNsense's merge did not keep the handler's name as a wildcard"
    return ''


def main(argv):
    try:
        answer = {'reason': probe(argv[0] if argv else FOLDER)}
    except Exception as e:      # an answer all the same: the check's reason
        answer = {'reason': 'stopped: %s' % e}
        if shortage(e):
            answer['short'] = '%s: %s' % (type(e).__name__, e)
    print(json.dumps(answer))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
