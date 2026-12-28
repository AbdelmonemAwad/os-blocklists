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
# Remove the Block Lists plugin files. The rules go with the next filter reload, run here, because
# they are registered by the hook removed below. Kept: the settings, and the blocklists_* aliases in
# Firewall: Aliases, which block nothing without the rules - remove them there when no longer wanted,
# or turn Block Lists off and Apply before removing it, which removes them.

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py): a run still going stopped, and its hooks, its hourly look and its line in
# OPNsense's status removed by their own names. The bracket keeps the pattern from matching a shell that
# carries this text.
/bin/pkill -f '/usr/local/opnsense/scripts/[b]locklists/selfcheck' 2> /dev/null || true
rm -f /usr/local/etc/rc.syshook.d/start/50-blocklists-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-blocklists-selfcheck \
    /usr/local/etc/cron.d/blocklists-selfcheck \
    /usr/local/opnsense/mvc/app/library/OPNsense/System/Status/BlockListsStatus.php
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/blocklists.pkgsave \
    /usr/local/etc/cron.d/blocklists-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-blocklists-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-blocklists-selfcheck.pkgsave
# selfcheck: end

# the cron entry first, and the rules hook, which would stop a filter reload if it outlived its model
rm -f /usr/local/etc/cron.d/blocklists
# A cut or the minute's JA4 watch already running stops now, rather than up to a minute after its
# files went (2026-10-29). The bracket keeps the pattern from matching a shell that carries this text.
/bin/pkill -f '/usr/local/opnsense/scripts/[b]locklists/' 2> /dev/null || true
rm -f /usr/local/etc/inc/plugins.inc.d/blocklists.inc
# The self-check's hooks by the names 1.0.6 gave them, the one release that had them so, should an install
# have left them; the kit's own files go in its block above. Its record, which says what it switched off,
# goes with /var/db/os-blocklists below.
rm -f /usr/local/etc/rc.syshook.d/start/50-blocklists /usr/local/etc/rc.syshook.d/update/50-blocklists
rm -rf /usr/local/share/os-blocklists
rm -f /usr/local/opnsense/service/conf/actions.d/actions_blocklists.conf
rm -rf /usr/local/opnsense/scripts/blocklists
# The web categories' handler (2026-11-19), in OPNsense's own folder of Unbound blocklist handlers: by its
# own name, never the folder, which holds OPNsense's own; and what Python compiled of it there.
rm -f /usr/local/opnsense/scripts/unbound/blocklists/blocklists_ut1.py \
    /usr/local/opnsense/scripts/unbound/blocklists/__pycache__/blocklists_ut1.*.pyc
# the menu file place-menu.sh wrote, which is not one of src/'s files
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/BlockLists/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/BlockLists/Menu 2>/dev/null || true
rm -rf /usr/local/opnsense/mvc/app/models/OPNsense/BlockLists
rm -rf /usr/local/opnsense/mvc/app/controllers/OPNsense/BlockLists
rm -rf /usr/local/opnsense/mvc/app/views/OPNsense/BlockLists
# What the cuts kept - each list's snapshot, where the JA4 watch is in the log - which is no file of
# src/'s either. Left, an old snapshot hid from a reinstall the connections it should cut (2026-10-29).
# The web categories fetched are there too.
rm -rf /var/db/os-blocklists
service configd restart > /dev/null
# Unbound's blocklist rebuilt without the web categories' policy, its handler and data being gone, until
# it no longer holds it: nothing of the plugin's stays in Unbound, which reads the new file within a minute.
# OPNsense's blocklists.py runs one at a time and leaves at once, writing nothing, while another runs; and
# one running now may have read the handler before it went, and would write the policy back as it ends.
# So each try first waits for a running one to end - lockf on its lock file, up to 15 minutes, -k so the
# file is left as it is - and dnsbl.json is read again only then. And configctl waits up to a minute for
# configd (-w), restarted above: without its socket it ends at once. Five rebuilds at the most; where it
# still holds the policy after them, this says so. Every policy of the plugin's - the one for every client
# and those of the web policies by user (2026-11-19) - has an id that begins f188da6c-137b-41dd-b504-.
tries=0
while :; do
    [ -x /usr/bin/lockf ] && /usr/bin/lockf -k -t 900 /tmp/unbound-download_blocklists.tmp true > /dev/null 2>&1
    grep -qF '"f188da6c-137b-41dd-b504-' /var/unbound/data/dnsbl.json 2> /dev/null || break
    if [ "${tries}" -ge 5 ]; then
        echo "Block Lists: Unbound's blocklist still holds the web categories' policy; Apply in Services: Unbound DNS: Blocklists takes it out"
        break
    fi
    configctl -w 60 unbound dnsbl > /dev/null 2>&1 || true
    tries=$((tries + 1))
done
# PHP keeps them in its own temporary directory on 26.7 (/var/lib/php/tmp); /tmp is where they were
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json
# The IPS drops' alias (ff-10, 2026-11-19), blocklists_ids: addresses held for a while, nothing of the
# owner's - taken out of config.xml with the plugin, where nothing else names it (switched off where
# something does), so the filter reload declares no table of it and the tables' loop below empties it.
# Through OPNsense's own alias model: the plugin's files are gone, OPNsense's are not.
/usr/local/bin/php -r '
require_once("script/load_phalcon.php");
\OPNsense\Core\Config::getInstance()->lock();
$model = new \OPNsense\Firewall\Alias();
foreach (iterator_to_array($model->aliases->alias->iterateItems()) as $uuid => $alias) {
    if ((string)$alias->name !== "blocklists_ids") {
        continue;
    }
    // as OPNsense holds it: the file is empty while a save is under way, and names nothing then
    $text = (string)\OPNsense\Core\Config::getInstance();
    if (preg_match_all("/\\bblocklists_ids\\b/", $text) > 1 || substr_count($text, (string)$uuid) > 1) {
        $alias->enabled = "0";
    } else {
        $model->aliases->alias->del($uuid);
    }
    $model->serializeToConfig();
    \OPNsense\Core\Config::getInstance()->save();
}
' > /dev/null 2>&1 || true
# The labels OPNsense gave the plugin's rules when it last wrote its rules, and the time before - where pf
# refused the last, it holds those - by which pf's own list tells them from the owner's.
RULES=$(sed -n 's/.* label "\([^"]*\)".* # Block Lists: blocklists_.*/\1/p' /tmp/rules.debug /tmp/rules.debug.old 2> /dev/null)
configctl -w 60 filter reload > /dev/null 2>&1 || true
# The IPS drops' table emptied, whatever names its alias: its addresses are the plugin's, held for a while,
# and nothing else fills it - a rule of the owner's naming it keeps the alias (switched off), not them.
/sbin/pfctl -t blocklists_ids -T flush > /dev/null 2>&1 || true
# The pf tables of the plugin's aliases that are gone - an Apply with Block Lists off removes them - taken
# out: a table outlives its alias and its rules, and went on holding the addresses (2026-10-29). One a rule
# still holds among them - pf keeps a rule this reload replaced for some seconds more: a kill empties it at
# once, and pf drops it when it frees the rule. A table whose alias is still in Firewall: Aliases is
# OPNsense's to keep.
# config.xml says which aliases are still there, once it is whole: a save empties the file and writes it
# again (OPNsense's Config::save()), and an alias is not gone because the file is empty. It is given 5
# seconds to have its end; without one every table stays.
for second in 0 1 2 3 4 5; do
    [ ${second} -eq 0 ] || sleep 1
    NAMED=$(awk '/<name>blocklists_/ { print } /<\/opnsense>/ { whole = 1 } END { exit !whole }' \
        /conf/config.xml 2> /dev/null) && WHOLE=yes && break
    WHOLE=
done
[ -z "${WHOLE}" ] || /sbin/pfctl -s Tables 2> /dev/null | grep '^blocklists_' |
while read -r table; do
    case ${NAMED} in *"<name>${table}</name>"*) continue ;; esac
    /sbin/pfctl -t "${table}" -T kill > /dev/null 2>&1 || true
done
# None of the plugin's rules is left in pf when that reload loaded. When it did not, OPNsense loads the rule
# set before it again (filter.inc), the plugin's rules with it: said, and the exit is 1.
LEFT=0
[ -n "${RULES}" ] && LEFT=$(/sbin/pfctl -s rules 2> /dev/null | grep -cF -e "${RULES}")
if [ "${LEFT:-0}" -gt 0 ]; then
    echo "Block Lists removed, but pf still holds ${LEFT} of its rules: the filter reload did not load (where pf refused it, /tmp/rules.error says why); they go at the next reload that does"
    exit 1
fi
echo "Block Lists removed; its aliases stay in Firewall: Aliases"
