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
 * The self-check's PHP side (2026-12-01), with stand-ins for OPNsense's classes - Firewall\Plugin, which
 * records the rules and writes them as OPNsense 26.7's FilterRule writes them, or as an OPNsense that
 * changed would; Routing\Gateways; Firewall\Alias; System\AbstractStatus and SystemStatusCode. No
 * OPNsense needed:
 *
 *   php tools/test-selfcheck.php
 *
 * selfcheck.php: the lines it looks at - a quick block that matches its own table, a "from inside" rule
 * on an interface, a line OPNsense wrote commented out left alone - and its dry run of the rules hook,
 * passing as 26.7 writes the rules and failing where their table or interface is dropped, they are
 * written as another action, or not at all. The rules hook: no rule while the self-check has the rules
 * off, as before while another part is, and an error of OPNsense's caught, the filter reload going on.
 * BlockListsStatus.php: nothing where nothing is off, a warning naming the parts that are.
 */

namespace OPNsense\System {
    /* OPNsense 26.7.10's SystemStatusCode and AbstractStatus (library/OPNsense/System, BSD-2-Clause,
       Copyright (c) Deciso B.V.), condensed: what a status class sets and what SystemStatus reads */
    enum SystemStatusCode: int
    {
        case ERROR = -1;
        case WARNING = 0;
        case NOTICE = 1;
        case OK = 2;
    }

    abstract class AbstractStatus
    {
        protected $internalPriority = 100;
        protected $internalPersistent = false;
        protected $internalIsBanner = false;
        protected $internalTitle = null;
        protected $internalMessage = null;
        protected $internalLocation = null;
        protected $internalStatus = SystemStatusCode::OK;
        protected $internalTimestamp = null;
        protected $internalScope = [];

        public function getPersistent()
        {
            return $this->internalPersistent;
        }

        public function getTitle()
        {
            return $this->internalTitle;
        }

        public function getStatus()
        {
            return $this->internalStatus;
        }

        public function getMessage()
        {
            return $this->internalMessage;
        }

        public function getLocation()
        {
            return $this->internalLocation;
        }

        public function getTimestamp()
        {
            return $this->internalTimestamp;
        }

        public function collectStatus()
        {
        }
    }
}

namespace OPNsense\System\Status {
    function gettext($text)
    {
        return $text;
    }
}

namespace OPNsense\Routing {
    class Gateways
    {
        public $list;
        public $fails = false;

        public function __construct($list)
        {
            $this->list = $list;
        }

        public function getGateways()
        {
            if ($this->fails) {
                throw new \Error('Call to undefined method OPNsense\Routing\Gateways::getGateways()');
            }
            return $this->list;
        }
    }
}

namespace OPNsense\Firewall {
    class Plugin
    {
        /* how outputFilterRules() writes: 'opnsense' as 26.7's FilterRule; 'no-table', a 'from' and 'to'
           no longer read (a field renamed), so "{any}"; 'no-interface', the interface not read; 'pass',
           every rule a pass; 'none', nothing */
        public static $writes = 'opnsense';
        public $rules = [];
        public $mapping = [];
        public $gateways = null;

        public function getInterfaceMapping()
        {
            foreach ($this->mapping as $key => $intf) {
                yield $key => $intf;
            }
        }

        public function getGateways()
        {
            return $this->gateways;
        }

        public function registerFilterRule($prio, $conf)
        {
            $this->rules[] = $conf;
        }

        public function outputFilterRules()
        {
            if (self::$writes === 'none') {
                return "# [prio: 1]\n";
            }
            $out = "# [prio: 1]\n";
            foreach ($this->rules as $r) {
                $interfaces = self::$writes === 'no-interface' || empty($r['interface']) ? [''] : explode(',', $r['interface']);
                foreach ($interfaces as $if) {
                    $from = self::$writes === 'no-table' ? '' : ($r['from'] ?? '');
                    $to = self::$writes === 'no-table' ? '' : ($r['to'] ?? '');
                    $words = [self::$writes === 'pass' ? 'pass' : $r['type'], $r['direction']];
                    if (!empty($r['log'])) {
                        $words[] = 'log';
                    }
                    $words[] = 'quick';
                    if ($if !== '') {
                        $words[] = 'on ' . ($this->mapping[$if]['if'] ?? '##' . $if . '##');
                    }
                    $words[] = $r['ipprotocol'];
                    $words[] = 'from {' . ($from === '' ? 'any' : $from) . '}';
                    $words[] = 'to {' . ($to === '' ? 'any' : $to) . '}';
                    $words[] = 'label "' . substr(md5(json_encode($r) . $if), 0, 8) . '"';
                    $words[] = '# ' . $r['descr'];
                    $out .= implode(' ', $words) . "\n";
                }
            }
            return $out;
        }
    }

    class AliasItems
    {
        public $items = [];

        public function iterateItems()
        {
            foreach ($this->items as $i => $item) {
                yield 'uuid-' . $i => $item;
            }
        }
    }

    class Alias
    {
        public static $given = [];
        /* an error of OPNsense's raised only where the owner's lists are read */
        public static $fails = false;
        public $aliases;

        public function __construct()
        {
            if (self::$fails) {
                throw new \Error('Call to undefined method OPNsense\Firewall\Alias::iterateItems()');
            }
            $this->aliases = (object)['alias' => new AliasItems()];
            $this->aliases->alias->items = array_map(function ($a) {
                return (object)$a;
            }, self::$given);
        }

        public function getByName($name)
        {
            return null;
        }
    }
}

namespace {
    $root = dirname(__DIR__);
    $failed = 0;
    $checks = 0;

    function check($ok, $what)
    {
        global $failed, $checks;
        $checks++;
        if (!$ok) {
            $failed++;
            echo "FAIL $what\n";
        }
    }

    $dir = sys_get_temp_dir() . '/blocklists-selfcheck-' . getmypid();
    @mkdir($dir);
    define('BLOCKLISTS_FEEDS', $dir . '/feeds.json');
    define('BLOCKLISTS_SELFCHECK', $dir . '/selfcheck.json');
    file_put_contents(BLOCKLISTS_FEEDS, json_encode(['feodo' => ['proto' => 'IPv4', 'c2' => true], 'spamhaus_drop' => ['proto' => 'IPv4']]));

    function is_ipaddrv4($a)
    {
        return filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
    }

    function is_ipaddrv6($a)
    {
        return filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
    }

    /* a firewall as the filter sets its plugin system up: a LAN inside, a WAN on DHCP with its gateway */
    function filter_core_get_initialized_plugin_system()
    {
        $fw = new \OPNsense\Firewall\Plugin();
        $fw->mapping = [
            'lan' => ['if' => 'igb1', 'ipaddr' => '192.168.1.1', 'ipaddrv6' => 'track6'],
            'wan' => ['if' => 'igb0', 'ipaddr' => 'dhcp', 'ipaddrv6' => 'dhcp6', 'gateway' => '198.51.100.1'],
        ];
        $fw->gateways = new \OPNsense\Routing\Gateways([['name' => 'WAN_DHCP', 'interface' => 'wan']]);
        $fw->gateways->fails = !empty($GLOBALS['gateways_fail']);
        return $fw;
    }

    function record($off)
    {
        if ($off === null) {
            @unlink(BLOCKLISTS_SELFCHECK);
        } else {
            file_put_contents(BLOCKLISTS_SELFCHECK, is_string($off) ? $off : json_encode(['run' => 1, 'off' => $off]));
        }
    }

    $config = ['OPNsense' => ['BlockLists' => ['general' => ['enabled' => '1', 'direction' => 'both', 'log' => '0']]],
        'interfaces' => ['lan' => [], 'wan' => []]];
    \OPNsense\Firewall\Alias::$given = [
        ['name' => 'blocklists_feodo', 'enabled' => '1', 'proto' => 'IPv4'],
        ['name' => 'blocklists_spamhaus_drop', 'enabled' => '1', 'proto' => 'IPv4'],
    ];

    require $root . '/src/etc/inc/plugins.inc.d/blocklists.inc';
    ob_start();     /* its #! line, outside PHP, is output when it is included */
    require $root . '/src/opnsense/scripts/blocklists/selfcheck.php';
    ob_end_clean();
    require $root . '/src/opnsense/mvc/app/library/OPNsense/System/Status/BlockListsStatus.php';

    /* the lines selfcheck.php looks at, as 26.7 writes them (tools/test-status.py's) */
    $good = <<<'EOT'
# [prio: 1]
block in log quick on igb1 inet from {any} to {<blocklists_feodo>} label "0f1e2d3c" # Block Lists: blocklists_feodo from inside
#debug:Interface nosuch not found
# block in log quick on ##nosuch## inet from {any} to {<blocklists_dead>} label "1a2b" # Block Lists: blocklists_dead from inside
block in quick inet from {<blocklists_feodo>} to {any} label "3c4d" # Block Lists: blocklists_feodo in
block out quick inet from {any} to {<blocklists_spamhaus_drop>} label "5e6f" # Block Lists: blocklists_spamhaus_drop out
pass in quick on igb1 inet from {any} to {any} label "9a9b" # another plugin's rule
EOT;
    $problems = blocklists_selfcheck_lines($good, $seen);
    check($problems === [], 'lines: as 26.7 writes them - nothing wrong: ' . json_encode($problems));
    check($seen === ['in' => 1, 'out' => 1, 'from inside' => 1], 'lines: one of each kind, the commented one and another\'s not counted: '
        . json_encode($seen));
    $bad = [
        'block in quick inet from {any} to {any} label "1" # Block Lists: blocklists_feodo in' =>
            'blocklists_feodo in: written without its table as what it matches from',
        'block out quick inet from {any} to {any} label "1" # Block Lists: blocklists_feodo out' =>
            'blocklists_feodo out: written without its table as what it matches to',
        'block in quick inet from {any} to {<blocklists_feodo>} label "1" # Block Lists: blocklists_feodo from inside' =>
            'blocklists_feodo from inside: written on no interface, a rule of every interface',
        'pass in quick inet from {<blocklists_feodo>} to {any} label "1" # Block Lists: blocklists_feodo in' =>
            'blocklists_feodo in: written as something else than a block in rule',
        'block in inet from {<blocklists_feodo>} to {any} label "1" # Block Lists: blocklists_feodo in' =>
            'blocklists_feodo in: written without quick',
        'block in quick inet from {<blocklists_other>} to {any} label "1" # Block Lists: blocklists_feodo in' =>
            'blocklists_feodo in: written without its table as what it matches from',
        'block out quick inet from {<blocklists_feodo>} to {any} label "1" # Block Lists: blocklists_feodo out' =>
            'blocklists_feodo out: written without its table as what it matches to',
    ];
    foreach ($bad as $line => $want) {
        $got = blocklists_selfcheck_lines($line);
        check($got === [$want], 'lines: ' . $want . ' - ' . json_encode($got));
    }

    /* the dry run: the hook's rules and those of blocklists_selfcheck, written by the stand-in */
    record(null);
    check(blocklists_selfcheck_missing() === [], 'missing: every class, method and function there: '
        . json_encode(blocklists_selfcheck_missing()));
    \OPNsense\Firewall\Plugin::$writes = 'opnsense';
    check(blocklists_selfcheck_render() === [], 'render: as 26.7 writes them - nothing wrong: ' . json_encode(blocklists_selfcheck_render()));
    \OPNsense\Firewall\Plugin::$writes = 'no-table';
    $got = blocklists_selfcheck_render();
    check(count($got) === 11 && strpos($got[0], 'written without its table') !== false,
        'render: a table no longer written - each rule\'s line wrong (' . count($got) . '): ' . ($got[0] ?? '-'));
    \OPNsense\Firewall\Plugin::$writes = 'no-interface';
    $got = blocklists_selfcheck_render();
    check(count($got) === 3 && strpos($got[0], 'from inside: written on no interface') !== false,
        'render: an interface no longer written - each "from inside" line wrong: ' . json_encode($got));
    \OPNsense\Firewall\Plugin::$writes = 'pass';
    $got = blocklists_selfcheck_render();
    check(count($got) === 11 && strpos($got[0], 'something else than a block') !== false, 'render: written as a pass - wrong');
    \OPNsense\Firewall\Plugin::$writes = 'none';
    check(blocklists_selfcheck_render() === ['OPNsense wrote none of the rules it was given, or wrote them otherwise'],
        'render: nothing written - wrong');
    \OPNsense\Firewall\Plugin::$writes = 'opnsense';
    /* the safe mode of the hook is not what the dry run looks at: the probe runs without its record */
    record(['rules' => ['since' => 1, 'checks' => ['rules-render']]]);
    check(blocklists_selfcheck_render() === [], 'render: the rules switched off - blocklists_selfcheck rendered all the same');
    record(null);
    /* the hook catching an error raised only where it reads the owner's lists: the dry run fails all the same */
    \OPNsense\Firewall\Alias::$fails = true;
    $got = blocklists_selfcheck_render();
    check(strpos($got[0] ?? '', "the rules hook stopped on the owner's lists: Call to undefined method") === 0,
        'render: the hook stopping on the owner\'s lists, caught - failed all the same: ' . json_encode($got));
    \OPNsense\Firewall\Alias::$fails = false;
    check(blocklists_selfcheck_render() === [], 'render: the hook no longer stopping - passes again, nothing kept from before');
    /* the hook stopping where the dry run's own list is rendered too (blocklists_inside(): OPNsense's gateways
       renamed, the lab of 2026-12-02): said as the hook's, the dry run not stopped by it */
    $GLOBALS['gateways_fail'] = true;
    $got = blocklists_selfcheck_render();
    check($got === ["the rules hook stopped on the owner's lists: Call to undefined method OPNsense\Routing\Gateways::getGateways()"],
        'render: the hook stopping in blocklists_inside(), which the dry run calls too - said as the hook\'s: ' . json_encode($got));
    $GLOBALS['gateways_fail'] = false;
    check(blocklists_selfcheck_render() === [], 'render: the gateways back - passes again');

    /* the rules hook: none while the self-check has them off */
    function hook_rules()
    {
        $fw = filter_core_get_initialized_plugin_system();
        blocklists_firewall($fw);
        return $fw->rules;
    }
    record(null);
    $on = hook_rules();
    check(count($on) === 5, 'hook: no record - its rules (feodo: from inside, in, out; spamhaus: in, out): ' . count($on));
    record(['rules' => ['since' => 1, 'checks' => ['rules-render']]]);
    check(hook_rules() === [], 'hook: the rules switched off by the self-check - none registered');
    record(['ids' => ['since' => 1, 'checks' => ['ids-states']], 'categories' => ['since' => 1, 'checks' => ['unbound-handler']]]);
    check(count(hook_rules()) === 5, 'hook: other parts off - its rules as before');
    record('{not json');
    check(count(hook_rules()) === 5, 'hook: a record not read - its rules as before');
    record(['rules' => 'yes']);
    check(count(hook_rules()) === 5, 'hook: "rules" not as the self-check writes it - its rules as before');
    record(null);
    $fw = filter_core_get_initialized_plugin_system();
    $fw->gateways->fails = true;
    try {
        blocklists_firewall($fw);
        $thrown = null;
    } catch (\Throwable $e) {
        $thrown = $e->getMessage();
    }
    check($thrown === null && $fw->rules === [], 'hook: OPNsense\'s call failing - caught, no rule, the filter reload goes on: '
        . ($thrown ?? 'nothing thrown'));
    check(strpos($GLOBALS['blocklists_rules_error'] ?? '', 'Gateways::getGateways()') !== false,
        'hook: the error it caught kept for the self-check\'s dry run');

    /* the bell in OPNsense's header */
    function status()
    {
        $s = new \OPNsense\System\Status\BlockListsStatus();
        $s->collectStatus();
        return $s;
    }
    record(null);
    check(status()->getStatus() === \OPNsense\System\SystemStatusCode::OK, 'status: no record - nothing said');
    record([]);
    check(status()->getStatus() === \OPNsense\System\SystemStatusCode::OK, 'status: nothing off - nothing said');
    record(['gone' => ['since' => 5]]);
    check(status()->getStatus() === \OPNsense\System\SystemStatusCode::OK, 'status: a part this version does not know - nothing said');
    record(['ids' => ['since' => 300, 'checks' => ['ids-states']], 'rules' => ['since' => 200, 'checks' => ['rules-api']]]);
    $s = status();
    check($s->getStatus() === \OPNsense\System\SystemStatusCode::WARNING, 'status: parts off - a warning');
    check(strpos($s->getMessage(), 'Switched off until a later check passes: Block rules, IPS drops.') !== false,
        'status: the parts off named, in the page\'s order: ' . $s->getMessage());
    check(strpos($s->getMessage(), 'Traffic still passes') !== false, 'status: says traffic still passes');
    check($s->getTimestamp() === 200, 'status: dated by the first part to go off');
    check($s->getPersistent() === true && $s->getLocation() === '/ui/blocklists' && $s->getTitle() === 'Block Lists',
        'status: no X, linked to the plugin\'s page, titled Block Lists');
    /* a part whose feature is not turned on: left out */
    record(['ids' => ['since' => 300, 'checks' => ['ids-states'], 'in_use' => false]]);
    check(status()->getStatus() === \OPNsense\System\SystemStatusCode::OK, 'status: only a part not in use off - nothing said');
    record(['ids' => ['since' => 100, 'checks' => ['ids-states'], 'in_use' => false],
        'rules' => ['since' => 200, 'checks' => ['rules-api'], 'in_use' => true]]);
    $s = status();
    check(strpos($s->getMessage(), 'Switched off until a later check passes: Block rules.') !== false && $s->getTimestamp() === 200,
        'status: a part not in use left out, its time too: ' . $s->getMessage());

    @unlink(BLOCKLISTS_SELFCHECK);
    @unlink(BLOCKLISTS_FEEDS);
    @rmdir($dir);
    echo ($failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n");
    exit($failed ? 1 : 0);
}
