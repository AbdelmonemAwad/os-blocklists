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
"""config.xml, read as OPNsense's own reader reads it (OPNsense\\Core\\Config::loadFromStream()): under a
shared lock.

A save empties the file before it writes it anew, and holds it under an exclusive lock until it is whole. Read
in that moment without asking for the lock it is empty, or cut short - and what watches it reads it again
exactly then, as its time has just changed. Every script of Block Lists that reads config.xml reads it here.

Read only: the file is opened to read, and nothing of it is kept.
"""
import fcntl
import xml.etree.ElementTree as ET


def root(path):
    """The root element of the file at path; OSError or ParseError where it cannot be read. A lock another
    process holds is not waited for while what was read is whole - it may be held for a whole request of the
    web GUI's, long before or after the file is written; where it is not, it is read again once that ends."""
    with open(path, 'rb') as handle:
        failure = None
        for wait in (False, True):
            locked = False
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_SH | (0 if wait else fcntl.LOCK_NB))
                locked = True
            except OSError:
                pass
            try:
                handle.seek(0)
                data = handle.read()
            finally:
                if locked:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            try:
                return ET.fromstring(data)
            except ET.ParseError as e:
                failure = e
        raise failure
