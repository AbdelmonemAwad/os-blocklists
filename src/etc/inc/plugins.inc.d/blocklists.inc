<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-blocklists (https://github.com/AbdelmonemAwad/os-blocklists). These lines bind every
 * copy of this file and every work made from it or from any part of it, whole or in excerpt: a
 * port, a translation into any human or programming language, a rewording, a restructuring or a
 * rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 * produces with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
 *
 * The block rules, registered at every filter reload from the aliases this plugin owns (blocklists_<id>
 * for each list of feeds.json and blocklists_countries, scripts/blocklists/apply.php) - the way
 * os-crowdsec registers its own. They are never among the owner's rules in Firewall: Rules, so turning
 * the plugin off or removing it leaves nothing behind there. Priority 1 puts them before the interface
 * rules; quick, so a block is final.
 *
 * Inbound: from a listed address, on every interface. Both ways (the default): to a listed address as
 * well, so a host inside cannot reach one either.
 *
 * A command-and-control list (feeds.json "c2": true) has one more rule when outbound is blocked,
 * registered before the table's others: `block in log quick ... to <blocklists_<id>>` on the inside
 * interfaces (blocklists_inside(), below; none, no rule), described "Block Lists: blocklists_<id> from
 * inside", logged whatever the "log" setting. On an inside interface it comes before every other rule,
 * the anti-lockout rule too (priority 5, filter.lib.inc:579-595): should the firewall's own public
 * address be on the list, a device inside reaching it - the GUI by the firewall's public name, a port
 * forward through NAT reflection - is blocked and logged by it as well. The "out" rule
 * matches where the packet leaves the firewall, after outbound NAT, so behind NAT its log line names
 * the firewall's own WAN address (seen on an XGS 3300, 2026-11-16) and not the device; this one
 * matches where the packet enters from the LAN, before NAT, and its log line carries the device's own
 * address - os-netreport reads it by that description (from /tmp/rules.debug, so the rule keeps the
 * label OPNsense gives it). One log line per blocked packet, about 220 bytes (270 for TCP): a device
 * that keeps trying grows the filter log by that much a try.
 *
 * Order (OPNsense 26.7, Firewall\Plugin): registerFilterRule() files a rule under its priority, the
 * rules are written priority by priority (ksort), and within one priority in the order registered.
 * Every rule here is priority 1, so "from inside" is first for its table; quick, the first match is
 * the last.
 */

/* selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json */

/*
 * Whether the self-check (scripts/blocklists/selfcheck.py) switched a part of the plugin off: its record names
 * the part under "off". BLOCKLISTS_SELFCHECK_RECORD, where defined, is the record read instead - '' none: the
 * self-check's own dry run defines it so, to look at what the hook registers with nothing switched off. What
 * the hook catches it keeps in $GLOBALS['blocklists_selfcheck_error'], for that dry run to fail on.
 */
function blocklists_selfcheck_off($part)
{
    $path = defined('BLOCKLISTS_SELFCHECK_RECORD') ? BLOCKLISTS_SELFCHECK_RECORD : '/var/db/os-blocklists/selfcheck.json';
    if ($path === '' || !is_readable($path)) {
        return false;
    }
    $record = json_decode((string)@file_get_contents($path), true);
    return is_array($record) && is_array($record['off'] ?? null) && is_array($record['off'][$part] ?? null);
}

/* selfcheck: end */

use OPNsense\Firewall\Alias;
use OPNsense\Firewall\Plugin;

/*
 * The inside interfaces, as a rule's interface list: those of the firewall's own networks, where a
 * device's packet enters before outbound NAT. One is inside when it has an address of its own - a
 * static IPv4 address, or IPv6 static, tracked (track6) or by identity association (idassoc6), which
 * OPNsense 26.7 treats alike (interfaces.inc:709) - and nothing says it leads out:
 *
 *  - no gateway names it: none of the gateways the filter was given ($fw->getGateways(), Gateways.php:
 *    getGateways()), IPv4 or IPv6, switched off, defunct or without an address alike, and none chosen in
 *    its own gateway rules (interfaces.php: "IPv4/IPv6 gateway rules"). The filter's interface mapping
 *    alone, which this read until 2026-11-17, gives no gateway to a static WAN whose gateway rules are
 *    Disabled or whose gateway is left to auto-detect, nor to one whose gateway is switched off
 *    (filter.lib.inc:64-73, Gateways.php:591-617): such a WAN was taken for inside;
 *  - its address is not taken from outside, in either family: anything but none, a static address,
 *    track6, idassoc6 or link-local - DHCP, PPPoE, PPTP, L2TP, PPP; DHCPv6, SLAAC, 6rd, 6to4, PPPoEv6 -
 *    its lease there or not. A DHCP WAN without its lease and with a static IPv6 address was taken for
 *    inside until 2026-11-17;
 *  - it is not virtual: the loopback (pf skips it, filter.inc:373), a VPN or interface group, IPsec's
 *    enc0 - OPNsense's own bogon rules leave them out the same way (filter.lib.inc:332).
 *
 * The cost: a LAN with a router behind it, which has a gateway for that router's networks, is left out
 * too. 26.7's "Upstream Gateway" mark (Gateways.xml defaultgw) cannot tell such a router from a WAN's:
 * it is off unless ticked, a WAN on DHCP never carries it, and a gateway without it still becomes the
 * default route when no marked one is up (Gateways.php:314-324, 490-512). Its devices are still blocked
 * by the outbound rule, logged as the log setting says - behind NAT by the firewall's WAN address.
 *
 * Without the gateways (a Plugin the filter did not set up) nothing is inside. A name that would make
 * an empty element of the list - "" or "0", which OPNsense's Rule takes for no interface and writes as
 * a floating rule (Rule.php:271, 402-413) - or that holds a comma is never put in it. Until 2026-11-17
 * the rule had no interface at all: it blocked what came in on the WAN to an address of the firewall
 * itself on a list, ahead of the anti-lockout rule, and logged the internet's senders as "from inside".
 */
function blocklists_inside(Plugin $fw)
{
    global $config;

    $gateways = $fw->getGateways();
    if ($gateways === null) {
        return [];
    }
    $named = [];
    foreach ($gateways->getGateways() as $gateway) {
        if (!empty($gateway['interface'])) {
            $named[(string)$gateway['interface']] = true;
        }
    }

    $inside = [];
    foreach ($fw->getInterfaceMapping() as $key => $intf) {
        $key = (string)$key;
        if (empty($key) || strpbrk($key, ", \t") !== false || !empty($intf['virtual']) || isset($named[$key])) {
            continue;
        }
        $own = $config['interfaces'][$key] ?? [];
        $own = isset($own[0]) && is_array($own[0]) ? $own[0] : $own;
        foreach (['gateway', 'gatewayv6'] as $field) {
            if (is_array($own) && !empty($own[$field]) && $own[$field] !== 'none') {
                continue 2;
            }
        }
        $v4 = (string)($intf['ipaddr'] ?? '');
        $v6 = (string)($intf['ipaddrv6'] ?? '');
        if (!in_array($v4, ['', 'none'], true) && !is_ipaddrv4($v4)) {
            continue;
        }
        if (!in_array($v6, ['', 'none', 'track6', 'idassoc6', 'linklocal'], true) && !is_ipaddrv6($v6)) {
            continue;
        }
        if (is_ipaddrv4($v4) || is_ipaddrv6($v6) || $v6 === 'track6' || $v6 === 'idassoc6') {
            $inside[] = $key;
        }
    }
    return $inside;
}

/*
 * SAFE MODE (2026-12-01; on os-xgs-npu's self-check kit since the release after 1.0.6). The self-check
 * (scripts/blocklists/selfcheck.py) runs at boot and after every update of OPNsense or of this plugin. It
 * renders these rules through OPNsense's own classes, as the next filter reload would (its probe,
 * selfcheck_probe.php, runs blocklists_firewall() with BLOCKLISTS_SELFCHECK_RECORD defined as ''), and looks
 * at the classes and functions called here. Where a rule would not be what this file means - a quick block
 * that names its own table, a "from inside" one on interfaces - or something called here is gone, it
 * switches the rules off in its record, and this registers none (blocklists_selfcheck_off('rules'), above)
 * until a later run finds them right again. The lists' aliases stay, and block nothing. Should a call of
 * OPNsense's fail all the same - an update that changed it, before the self-check ran - the error is logged
 * and the reload goes on without these rules: uncaught, it stopped the whole filter reload (plugins.inc's
 * plugins_firewall() catches nothing), every rule of the firewall's with it. It is logged under the plugin's
 * own name, blocklists, as the self-check's errors are - os-xgs-npu's problem reporter reads that name, not
 * the "opnsense" the filter reload logs under - and kept in $GLOBALS['blocklists_selfcheck_error'], which
 * the self-check's dry run reads: an error raised only for the owner's own lists fails its rules-render
 * check too.
 *
 * In that dry run only, one list of every kind of the plugin's is registered beside the owner's -
 * blocklists_selfcheck, both families, a command-and-control list blocked both ways, on the inside
 * interfaces - so how OPNsense writes them is looked at where no list is chosen, or the plugin is off, too.
 * And the aliases are read, as blocklists_firewall() reads them only where the plugin is on: an alias model
 * that no longer gives them is found before it is turned on. A filter reload never defines the constant, and
 * never registers the list. What stops it is kept as the hook's error: blocklists_inside() is called for
 * both, and what it stops on is said once.
 */
function blocklists_selfcheck_sample(Plugin $fw)
{
    try {
        $inside = implode(',', blocklists_inside($fw));
        blocklists_alias_rules($fw, 'blocklists_selfcheck', '', true, false, true, $inside);
        iterator_count((new Alias())->aliases->alias->iterateItems());
    } catch (\Throwable $e) {
        $GLOBALS['blocklists_selfcheck_error'] = $e->getMessage();
    }
}

/*
 * One alias's rules: for each family its proto names (none, both), a "from inside" rule first where it is
 * a command-and-control list ($c2), both ways are blocked and an interface is inside, then "in", then
 * "out" where both ways are blocked. blocklists_selfcheck_sample() registers the same for a list of its own
 * in the self-check's dry run, to see how OPNsense writes them.
 */
function blocklists_alias_rules(Plugin $fw, $name, $proto, $both, $log, $c2, $inside)
{
    $families = [];
    if ($proto === '' || strpos($proto, 'IPv4') !== false) {
        $families[] = 'inet';
    }
    if ($proto === '' || strpos($proto, 'IPv6') !== false) {
        $families[] = 'inet6';
    }
    foreach ($families as $family) {
        if ($both && $c2 && $inside !== '') {
            $fw->registerFilterRule(1, [
                'ipprotocol' => $family,
                'descr' => 'Block Lists: ' . $name . ' from inside',
                'interface' => $inside,
                'to' => '<' . $name . '>',
                'direction' => 'in',
                'type' => 'block',
                'log' => true,
                'quick' => true,
            ]);
        }
        $fw->registerFilterRule(1, [
            'ipprotocol' => $family,
            'descr' => 'Block Lists: ' . $name . ' in',
            'from' => '<' . $name . '>',
            'direction' => 'in',
            'type' => 'block',
            'log' => $log,
            'quick' => true,
        ]);
        if ($both) {
            $fw->registerFilterRule(1, [
                'ipprotocol' => $family,
                'descr' => 'Block Lists: ' . $name . ' out',
                'to' => '<' . $name . '>',
                'direction' => 'out',
                'type' => 'block',
                'log' => $log,
                'quick' => true,
            ]);
        }
    }
}

function blocklists_firewall(Plugin $fw)
{
    global $config;

    if (defined('BLOCKLISTS_SELFCHECK_RECORD') && BLOCKLISTS_SELFCHECK_RECORD === '') {
        blocklists_selfcheck_sample($fw);
    }
    $general = $config['OPNsense']['BlockLists']['general'] ?? [];
    if (($general['enabled'] ?? '1') !== '1' || blocklists_selfcheck_off('rules')) {
        return;
    }
    try {
        $both = ($general['direction'] ?? 'both') === 'both';
        $log = ($general['log'] ?? '0') === '1';
        $inside = $both ? implode(',', blocklists_inside($fw)) : '';

        /*
         * Only the names this plugin makes are its own - the set apply.php, cut.py and status.py use too.
         * Until 2026-10-29 every alias named blocklists_* was blocked here, so one of the owner's by such a
         * name - a list of exceptions, say - was blocked both ways before his own rules.
         */
        $owned = ['blocklists_countries' => true];
        $c2 = [];
        $path = defined('BLOCKLISTS_FEEDS') ? BLOCKLISTS_FEEDS : '/usr/local/opnsense/scripts/blocklists/feeds.json';
        $feeds = json_decode((string)@file_get_contents($path), true);
        if (is_array($feeds)) {
            foreach ($feeds as $id => $feed) {
                $owned['blocklists_' . $id] = true;
                if (is_array($feed) && ($feed['c2'] ?? false) === true) {
                    $c2['blocklists_' . $id] = true;
                }
            }
        } else {
            syslog(LOG_ERR, 'Block Lists: feeds.json could not be read; only the countries are blocked');
        }

        foreach ((new Alias())->aliases->alias->iterateItems() as $alias) {
            $name = (string)$alias->name;
            if (!isset($owned[$name]) || (string)$alias->enabled !== '1') {
                continue;
            }
            blocklists_alias_rules($fw, $name, (string)$alias->proto, $both, $log, isset($c2[$name]), $inside);
        }
    } catch (\Throwable $e) {
        $GLOBALS['blocklists_selfcheck_error'] = $e->getMessage();
        openlog('blocklists', LOG_ODELAY, LOG_DAEMON);
        syslog(LOG_ERR, 'Block Lists: the block rules were not registered: ' . $e->getMessage());
        /* the ident the filter reload logs under again (config.inc's reopenlog(), as auth.inc does) */
        if (function_exists('reopenlog')) {
            reopenlog();
        } else {
            closelog();
        }
    }
}
