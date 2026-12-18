#!/usr/local/bin/php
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
 * The self-check's look at OPNsense's PHP (2026-12-01): selfcheck.py runs this and reads its answer, one
 * JSON object, {"checks": [{"id", "part", "ok", "reason"}]}. Read only: nothing is given to pf, nothing
 * written, config.xml not saved.
 *
 *   rules-api      part "rules": the classes, methods and functions the rules hook
 *                  (plugins.inc.d/blocklists.inc) calls, and the one this dry run needs, are there -
 *                  OPNsense's Firewall\Plugin, Routing\Gateways and Firewall\Alias, util.inc's
 *                  is_ipaddrv4() and is_ipaddrv6(), filter.lib.inc's
 *                  filter_core_get_initialized_plugin_system().
 *   rules-render   part "rules": the hook's rules as OPNsense writes them. The firewall's plugin system is
 *                  set up as the filter sets it up (filter_core_get_initialized_plugin_system(), which
 *                  OPNsense's own NAT pages call the same way, to read), the hook registers the owner's
 *                  lists into it with its safe mode not read, and one list of every kind of its own -
 *                  blocklists_selfcheck, both families, a command-and-control list blocked both ways - is
 *                  registered beside them, so the rendering is looked at where no list is chosen too. Every
 *                  line OPNsense writes for them (outputFilterRules()) must be a quick block that matches
 *                  its own table where the hook put it: coming in from it, going out to it, from inside
 *                  to it on the inside interfaces. A rule whose table OPNsense dropped would be written
 *                  "from {any} to {any}" - a block of everything - and one whose interface it dropped a
 *                  floating rule on every interface: that is what this is for. An error the hook catches
 *                  while it registers the owner's lists - it keeps it in $GLOBALS['blocklists_rules_error'],
 *                  so the filter reload goes on - fails it too.
 *   model          no part: the plugin's model loads and Firewall\Alias has getByName(), which apply.php
 *                  calls - without them the page's Apply fails, and blocks nothing more.
 *
 * A file of OPNsense's that cannot be loaded, or an error in one of these, is the reason of the check it
 * stopped. PHP's errors are not logged here (log_errors off): OPNsense's crash reporter reads that log.
 */

const BLOCKLISTS_SELFCHECK_TABLE = 'blocklists_selfcheck';

/*
 * What is wrong with the lines OPNsense wrote for the hook's rules, [reasons]; $seen counts them by
 * kind. A line of the hook's ends in its description, "# Block Lists: <table> <in|out|from inside>"; one
 * OPNsense wrote commented out - a rule it could not place - blocks nothing and is not looked at.
 */
function blocklists_selfcheck_lines($text, &$seen = null)
{
    $problems = [];
    $seen = ['in' => 0, 'out' => 0, 'from inside' => 0];
    foreach (preg_split('/\r?\n/', (string)$text) as $line) {
        if (!preg_match('/# Block Lists: (blocklists_[A-Za-z0-9_]+) (in|out|from inside)\s*$/', $line, $m)) {
            continue;
        }
        if (strpos(ltrim($line), '#') === 0) {
            continue;
        }
        $table = $m[1];
        $kind = $m[2];
        $seen[$kind]++;
        $direction = $kind === 'out' ? 'out' : 'in';
        $field = $kind === 'in' ? 'from' : 'to';
        $quoted = preg_quote('<' . $table . '>', '/');
        if (!preg_match('/^block ' . $direction . '\s/', $line)) {
            $problems[] = sprintf('%s %s: written as something else than a block %s rule', $table, $kind, $direction);
        } elseif (!preg_match('/\squick\s/', $line)) {
            $problems[] = sprintf('%s %s: written without quick', $table, $kind);
        } elseif (!preg_match('/\s' . $field . ' \{?' . $quoted . '\}?\s/', $line)) {
            $problems[] = sprintf('%s %s: written without its table as what it matches %s', $table, $kind, $field);
        } elseif ($kind === 'from inside' && !preg_match('/\son \S/', $line)) {
            $problems[] = sprintf('%s from inside: written on no interface, a rule of every interface', $table);
        }
    }
    return $problems;
}

/* What the hook and this dry run call that is not there: [names] */
function blocklists_selfcheck_missing()
{
    $missing = [];
    $classes = [
        'OPNsense\Firewall\Plugin' => ['registerFilterRule', 'getInterfaceMapping', 'getGateways', 'outputFilterRules'],
        'OPNsense\Routing\Gateways' => ['getGateways'],
        'OPNsense\Firewall\Alias' => [],
    ];
    foreach ($classes as $class => $methods) {
        if (!class_exists($class)) {
            $missing[] = $class;
            continue;
        }
        foreach ($methods as $method) {
            if (!method_exists($class, $method)) {
                $missing[] = $class . '::' . $method . '()';
            }
        }
    }
    $functions = ['is_ipaddrv4', 'is_ipaddrv6', 'filter_core_get_initialized_plugin_system',
        'blocklists_firewall', 'blocklists_alias_rules', 'blocklists_inside'];
    foreach ($functions as $function) {
        if (!function_exists($function)) {
            $missing[] = $function . '()';
        }
    }
    if (class_exists('OPNsense\Firewall\Alias')) {
        $items = (new \OPNsense\Firewall\Alias())->aliases->alias ?? null;
        if (!is_object($items) || !method_exists($items, 'iterateItems')) {
            $missing[] = 'OPNsense\Firewall\Alias: aliases->alias->iterateItems()';
        }
    }
    return $missing;
}

/* The hook's rules rendered by OPNsense's classes, and what is wrong with them: [reasons] */
function blocklists_selfcheck_render()
{
    $fw = filter_core_get_initialized_plugin_system();
    /* the hook catches its own errors, so the filter reload goes on; it keeps the last one here */
    unset($GLOBALS['blocklists_rules_error']);
    blocklists_firewall($fw);
    $stopped = $GLOBALS['blocklists_rules_error'] ?? null;
    $problems = [];
    try {
        $inside = implode(',', blocklists_inside($fw));
        blocklists_alias_rules($fw, BLOCKLISTS_SELFCHECK_TABLE, '', true, false, true, $inside);
        $problems = blocklists_selfcheck_lines($fw->outputFilterRules(), $seen);
        if ($seen['in'] === 0 || $seen['out'] === 0) {
            $problems[] = 'OPNsense wrote none of the rules it was given, or wrote them otherwise';
        } elseif ($inside !== '' && $seen['from inside'] === 0) {
            $problems[] = 'OPNsense wrote no "from inside" rule on the inside interfaces (' . $inside . ')';
        }
    } catch (\Throwable $e) {
        /* what the hook stopped on can stop this list of its own too - blocklists_inside() is called for
           both: said once, as the hook's (the lab, 2026-12-02); an error of this list's alone is its own */
        if ($stopped === null) {
            throw $e;
        }
    }
    if ($stopped !== null) {
        array_unshift($problems, "the rules hook stopped on the owner's lists: " . $stopped);
    }
    return $problems;
}

function blocklists_selfcheck_result($id, $part, $reasons)
{
    return ['id' => $id, 'part' => $part, 'ok' => empty($reasons), 'reason' => implode('; ', $reasons)];
}

if (PHP_SAPI === 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    ini_set('log_errors', '0');
    ini_set('display_errors', 'stderr');
    /* the rules hook with its safe mode not read: this looks at the rules it would register */
    define('BLOCKLISTS_SELFCHECK', '');
    $hook = getenv('BLOCKLISTS_HOOK') ?: '/usr/local/etc/inc/plugins.inc.d/blocklists.inc';
    $checks = [];
    ob_start();
    try {
        foreach (['config.inc', 'util.inc', 'interfaces.inc', 'filter.inc', $hook] as $file) {
            if (!(include_once $file)) {
                throw new \Exception($file . ' could not be loaded');
            }
        }
        $stopped = null;
    } catch (\Throwable $e) {
        $stopped = $e->getMessage();
    }
    if ($stopped !== null) {
        $checks[] = blocklists_selfcheck_result('rules-api', 'rules', [$stopped]);
        $checks[] = blocklists_selfcheck_result('rules-render', 'rules', ['not looked at: ' . $stopped]);
    } else {
        try {
            $missing = blocklists_selfcheck_missing();
            $checks[] = blocklists_selfcheck_result('rules-api', 'rules',
                empty($missing) ? [] : ['not there: ' . implode(', ', $missing)]);
        } catch (\Throwable $e) {
            $missing = [$e->getMessage()];
            $checks[] = blocklists_selfcheck_result('rules-api', 'rules', ['stopped: ' . $e->getMessage()]);
        }
        try {
            $checks[] = blocklists_selfcheck_result('rules-render', 'rules',
                empty($missing) ? blocklists_selfcheck_render() : ['not looked at: what it calls is not there']);
        } catch (\Throwable $e) {
            $checks[] = blocklists_selfcheck_result('rules-render', 'rules', ['stopped: ' . $e->getMessage()]);
        }
        try {
            $reasons = [];
            if (!class_exists('OPNsense\BlockLists\BlockLists')) {
                $reasons[] = 'OPNsense\BlockLists\BlockLists not there';
            } else {
                new \OPNsense\BlockLists\BlockLists();
            }
            if (!method_exists('OPNsense\Firewall\Alias', 'getByName')) {
                $reasons[] = 'OPNsense\Firewall\Alias::getByName() not there';
            }
            $checks[] = blocklists_selfcheck_result('model', null, $reasons);
        } catch (\Throwable $e) {
            $checks[] = blocklists_selfcheck_result('model', null, ['stopped: ' . $e->getMessage()]);
        }
    }
    ob_end_clean();
    echo json_encode(['checks' => $checks]) . "\n";
    exit(0);
}
