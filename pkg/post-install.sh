#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
# Origin: os-blocklists (https://github.com/AbdelmonemAwad/os-blocklists). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
#
# Run by pkg(8) after the files of os-blocklists are in place, on install and on upgrade alike.
# tools/make-package.sh inlines it into the package manifest. The first block and the registration
# are what every OPNsense plugin runs; the chmod lines and syntax checks of install/install.sh are
# not repeated, for the reasons os-netreport's post-install gives.

if [ -f /usr/local/etc/rc.d/configd ]; then
	/usr/local/etc/rc.d/configd restart
fi

install -d -o root -g wheel -m 0750 /var/db/os-blocklists

# The self-check files of 1.0.6, the one release that had them, where an install from its archive left them:
# they are no files of a package, so pkg does not take them away. Its hooks by their old names - the kit's are
# 50-blocklists-selfcheck - and its PHP look, now the kit's selfcheck_probe.php. Left, the old hooks would
# start the check twice. install/install.sh takes away the same.
rm -f /usr/local/etc/rc.syshook.d/start/50-blocklists /usr/local/etc/rc.syshook.d/update/50-blocklists \
    /usr/local/opnsense/scripts/blocklists/selfcheck.php

if [ -f /usr/local/opnsense/mvc/script/run_migrations.php ]; then
	/usr/local/opnsense/mvc/script/run_migrations.php OPNsense/BlockLists
fi

if [ -x /usr/local/opnsense/scripts/firmware/register.php ]; then
	/usr/local/opnsense/scripts/firmware/register.php install os-blocklists > /dev/null 2>&1 || true
fi

if [ -f /usr/local/etc/rc.configure_plugins ]; then
	echo "Reloading plugin configuration"
	/usr/local/etc/rc.configure_plugins POST_INSTALL
fi

# The fetch frequency the settings say, written into the plugin's own aliases already there - for an
# update from a version that fetched every list once a day (until 2026-11-16). fetch-frequency.php
# changes the updatefreq of those switched on and nothing else, saves config.xml only when one
# changed, and says what it did here and in the system log (blocklists); install/install.sh runs the
# same step. Until 2026-11-17 this ran the page's whole Apply, its output thrown away. Before the
# filter reload below, which hands the aliases' settings to OPNsense's alias updater.
if [ -x /usr/local/opnsense/scripts/blocklists/fetch-frequency.php ]; then
	/usr/local/opnsense/scripts/blocklists/fetch-frequency.php || true
fi

# the rules hook is read at a filter reload; an upgrade's new hook takes effect now
[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl filter reload > /dev/null 2>&1 || true

# Where web categories are applied, Unbound's blocklist rebuilt (configctl unbound dnsbl), so the handler
# the package just put in OPNsense's folder of Unbound blocklist handlers is the one its data comes from;
# where none is, nothing is run. Nothing is fetched here. install/install.sh runs the same.
if [ -x /usr/local/opnsense/scripts/blocklists/categories.py ]; then
	/usr/local/opnsense/scripts/blocklists/categories.py --installed || true
fi

# The page's place in the menu: the XGS section where os-xgs-npu is installed, Firewall where it is
# not. The menu file is not one of the package's files; place-menu.sh writes it and says which it
# chose.
WHERE=
if [ -x /usr/local/opnsense/scripts/blocklists/place-menu.sh ]; then
	WHERE=$(/usr/local/opnsense/scripts/blocklists/place-menu.sh) || WHERE=
fi
case "${WHERE}" in
xgs)	echo "Block Lists installed: the page is at XGS > Block Lists" ;;
own)	echo "Block Lists installed: the page is at Firewall > Block Lists" ;;
*)	echo "Block Lists installed; its menu file was not written: run /usr/local/opnsense/scripts/blocklists/place-menu.sh" ;;
esac

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/blocklists.pkgsave \
    /usr/local/etc/cron.d/blocklists-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-blocklists-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-blocklists-selfcheck.pkgsave
# The self-check (selfcheck.py), as after every install or update of the plugin. pkg is still in its
# transaction here, so it is started detached and waits (--wait) until pkg and OPNsense's firmware run have
# ended. install/install.sh runs the same.
if [ -x /usr/local/opnsense/scripts/blocklists/selfcheck.py ]; then
	/usr/sbin/daemon -f /usr/local/opnsense/scripts/blocklists/selfcheck.py --after install --wait > /dev/null 2>&1 || true
fi
# selfcheck: end
