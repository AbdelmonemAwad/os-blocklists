# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-blocklists (https://github.com/AbdelmonemAwad/os-blocklists). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""The self-check's safe mode as the plugin's scripts read it (2026-12-01). selfcheck.py writes RECORD;
this reads it, and nothing else - no import of the plugin's own, so every script can import it.

    off('ids')      the record of that part switched off - {'since', 'checks', 'opnsense'} - or None
    since()         when RECORD last changed (its mtime), or None: a watcher that runs for a minute
                    reads it again when it changes

The parts (selfcheck.PARTS): 'rules', the block rules the rules hook registers (plugins.inc.d/blocklists.inc
reads RECORD itself, in PHP); 'ids', what the IPS drops (ids_list.py); 'categories', the web categories in
Unbound (categories.py, and the Unbound handler, which reads RECORD itself). A part is off only where the
last run of the self-check found a check of its own failing; a RECORD missing or unreadable switches
nothing off.
"""
import json
import os

RECORD = '/var/db/os-blocklists/selfcheck.json'


def record(path=None):
    """RECORD as a dict; {} where it is missing or not what selfcheck.py writes."""
    try:
        with open(path or RECORD, encoding='utf-8') as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def off(part, path=None):
    """The record of a part the self-check switched off, or None where it is on."""
    parts = record(path).get('off')
    if isinstance(parts, dict) and isinstance(parts.get(part), dict):
        return parts[part]
    return None


def since(path=None):
    try:
        return os.stat(path or RECORD).st_mtime
    except OSError:
        return None
