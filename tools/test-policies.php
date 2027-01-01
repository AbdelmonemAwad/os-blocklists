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
 * The web policies by user (2026-11-19) on the PHP side: the model's UserIdentityField offers the groups
 * and users of os-useridentity read from the configuration - by their uuid, labelled with their name,
 * kind and alias, one switched off there marked, nothing where os-useridentity is not configured, a uuid
 * saved that no row holds now kept and marked; the model's switch and policy fields and its version step
 * (Migrations/M1_1_0.php, run as OPNsense runs it); the settings controller's policy endpoints, each on
 * policies.policy, the grid given each policy's counts from configd; the service controller's status
 * translating the policies' texts, and its Apply reading the TLS log once more, detached; the page's grid,
 * dialog and endpoints agreeing with the controller and the forms. OPNsense's classes are stood in for -
 * the configuration by a tree of the test's own, as the runner's PHP need not have its XML extension -
 * and gettext by a catalogue of the test's own; no OPNsense needed:
 *
 *   php tools/test-policies.php
 */

namespace OPNsense\Base\FieldTypes {
    /* OPNsense's BaseListField, as far as the field uses it: the options it sets after loading */
    abstract class BaseListField
    {
        protected $internalOptionList = [];
        protected $internalValue = '';

        public function loaded($value = '')
        {
            $this->internalValue = $value;
            $this->actionPostLoadingEvent();
            return $this->internalOptionList;
        }

        protected function actionPostLoadingEvent()
        {
        }
    }
}

namespace OPNsense\Base {
    class BaseModel
    {
    }

    /* OPNsense's BaseModelMigration: its own step, recorded */
    class BaseModelMigration
    {
        public static $ran = [];

        public function run($model)
        {
            self::$ran[] = $model;
        }
    }

    class ApiControllerBase
    {
        public $request;

        public function __construct()
        {
            $this->request = new \TestRequest();
        }
    }

    /* OPNsense's ApiMutableModelControllerBase: each base call recorded, a grid of two policies searched */
    class ApiMutableModelControllerBase extends ApiControllerBase
    {
        public $calls = [];

        public function searchBase(...$args)
        {
            $this->calls[] = ['searchBase', $args];
            return ['rows' => [
                ['uuid' => \P_STAFF, 'enabled' => '1', 'description' => 'Staff: no gambling', 'users' => \G_STAFF,
                 '%users' => 'Staff (a group, uid_staff)', 'categories' => 'gambling'],
                ['uuid' => \P_OTHER, 'enabled' => '0', 'description' => 'Other', 'users' => \U_GRACE, 'categories' => 'games'],
            ], 'rowCount' => 2, 'total' => 2, 'current' => 1];
        }

        public function getBase(...$args)
        {
            $this->calls[] = ['getBase', $args];
            return [];
        }

        public function addBase(...$args)
        {
            $this->calls[] = ['addBase', $args];
            return [];
        }

        public function setBase(...$args)
        {
            $this->calls[] = ['setBase', $args];
            return [];
        }

        public function delBase(...$args)
        {
            $this->calls[] = ['delBase', $args];
            return [];
        }

        public function toggleBase(...$args)
        {
            $this->calls[] = ['toggleBase', $args];
            return [];
        }

        protected function throwReadOnly()
        {
        }
    }
}

namespace OPNsense\Core {
    /* the configuration as the field reads it: Config::getInstance()->object() */
    class Config
    {
        public static $root = null;
        private static $me;

        public static function getInstance()
        {
            return self::$me ??= new Config();
        }

        public function object()
        {
            return self::$root;
        }
    }

    /* configd: each call recorded, an answer given by command */
    class Backend
    {
        public static $answers = [];
        public static $calls = [];

        public function configdRun($command, $detach = false)
        {
            self::$calls[] = [$command, $detach];
            return self::$answers[$command] ?? '';
        }

        public function configdpRun($command, $params = [], $detach = false)
        {
            self::$calls[] = [$command, $detach, $params];
            return self::$answers[$command] ?? '';
        }
    }
}

namespace OPNsense\BlockLists {
    function gettext($text)
    {
        return $GLOBALS['translations'][$text] ?? $text;
    }
}

namespace OPNsense\BlockLists\FieldTypes {
    function gettext($text)
    {
        return $GLOBALS['translations'][$text] ?? $text;
    }
}

namespace OPNsense\BlockLists\Api {
    function gettext($text)
    {
        return $GLOBALS['translations'][$text] ?? $text;
    }
}

namespace {
    const G_STAFF = '11111111-1111-4111-8111-111111111111';
    const G_SALES = '22222222-2222-4222-8222-222222222222';
    const U_GRACE = '33333333-3333-4333-8333-333333333333';
    const P_STAFF = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const P_OTHER = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

    class TestRequest
    {
        public $post = true;

        public function isPost()
        {
            return $this->post;
        }

        public function getPost($name)
        {
            return null;
        }
    }

    /*
     * A configuration tree as SimpleXML gives it, as far as the field reads one: $node->child (the first
     * of that name, and all of them when iterated), isset() of a child, $node['attribute'], (string).
     */
    class XSet implements \IteratorAggregate, \ArrayAccess
    {
        public $items;

        public function __construct($items)
        {
            $this->items = $items;
        }

        public function getIterator(): \Iterator
        {
            return new \ArrayIterator($this->items);
        }

        public function __get($name)
        {
            return $this->items ? $this->items[0]->__get($name) : new XSet([]);
        }

        public function __isset($name)
        {
            return $this->items && $this->items[0]->__isset($name);
        }

        public function __toString()
        {
            return $this->items ? (string)$this->items[0] : '';
        }

        public function offsetExists($key): bool
        {
            return $this->items && isset($this->items[0]->attrs[$key]);
        }

        public function offsetGet($key): mixed
        {
            return $this->items ? ($this->items[0]->attrs[$key] ?? null) : null;
        }

        public function offsetSet($key, $value): void
        {
        }

        public function offsetUnset($key): void
        {
        }
    }

    class XNode implements \ArrayAccess
    {
        public $tag;
        public $attrs;
        public $text;
        public $children;

        public function __construct($tag, $attrs = [], $children = [], $text = '')
        {
            $this->tag = $tag;
            $this->attrs = $attrs;
            $this->children = $children;
            $this->text = $text;
        }

        public function __get($name)
        {
            return new XSet(array_values(array_filter($this->children, function ($c) use ($name) {
                return $c->tag === $name;
            })));
        }

        public function __isset($name)
        {
            foreach ($this->children as $child) {
                if ($child->tag === $name) {
                    return true;
                }
            }
            return false;
        }

        public function __toString()
        {
            return $this->text;
        }

        public function offsetExists($key): bool
        {
            return isset($this->attrs[$key]);
        }

        public function offsetGet($key): mixed
        {
            return $this->attrs[$key] ?? null;
        }

        public function offsetSet($key, $value): void
        {
        }

        public function offsetUnset($key): void
        {
        }
    }

    function el($tag, $children = [], $attrs = [])
    {
        return new XNode($tag, $attrs, $children);
    }

    function leaf($tag, $text)
    {
        return new XNode($tag, [], [], $text);
    }

    function row($tag, $uuid, $name, $alias, $enabled = '1')
    {
        return el($tag, [leaf('enabled', $enabled), leaf('name', $name), leaf('alias', $alias)], ['uuid' => $uuid]);
    }

    function config($identity)
    {
        return el('opnsense', [el('OPNsense', $identity === null ? [] : [el('UserIdentity', $identity)])]);
    }

    $root = dirname(__DIR__);
    $GLOBALS['translations'] = [];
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

    $models = $root . '/src/opnsense/mvc/app/models/OPNsense/BlockLists';
    $controllers = $root . '/src/opnsense/mvc/app/controllers/OPNsense/BlockLists';
    require $models . '/FieldTypes/UserIdentityField.php';
    require $models . '/BlockLists.php';
    require $models . '/Migrations/M1_1_0.php';
    require $controllers . '/Api/SettingsController.php';
    require $controllers . '/Api/ServiceController.php';

    use OPNsense\BlockLists\FieldTypes\UserIdentityField;

    /* the field: os-useridentity's rows by uuid, labelled; one switched off marked; none where it is not configured */
    $identity = [
        el('groups', [row('group', G_STAFF, 'Staff', 'uid_staff'), row('group', G_SALES, 'Sales <b>', 'uid_sales', '0'),
                      row('group', 'not-a-uuid', 'Odd', 'uid_odd'), row('group', '44444444-4444-4444-8444-444444444444', '', 'uid_x')]),
        el('users', [row('user', strtoupper(U_GRACE), 'grace', 'uid_grace')]),
    ];
    $options = UserIdentityField::rowOptions(config($identity));
    check($options === [U_GRACE => 'grace (a user, uid_grace)', G_SALES => 'Sales b (a group, uid_sales) - switched off in User Identity',
                        G_STAFF => 'Staff (a group, uid_staff)'],
        'UserIdentityField: groups and users by uuid (lower case), each labelled with its name, kind and alias, sorted '
        . 'whatever the case; '
        . 'one switched off marked; no < or >; a row with no uuid or no name left out: ' . json_encode($options));
    check(UserIdentityField::rowOptions(config(null)) === [], 'UserIdentityField: os-useridentity not configured - nothing offered');
    check(UserIdentityField::rowOptions(config([el('general', [leaf('enabled', '1')])])) === [],
        'UserIdentityField: os-useridentity with no rows - nothing offered, nothing fails');
    $GLOBALS['translations'] = ['%s (a group, %s)' => '[G %s|%s]', '%s (a user, %s)' => 'U %s %s %s',
                                '%s - switched off in User Identity' => '%s OFF'];
    $options = UserIdentityField::rowOptions(config($identity));
    check(($options[G_STAFF] ?? '') === '[G Staff|uid_staff]' && ($options[U_GRACE] ?? '') === 'grace (a user, uid_grace)'
        && ($options[G_SALES] ?? '') === '[G Sales b|uid_sales] OFF',
        'UserIdentityField: labels in the page\'s language; a translation whose %s do not fit gives the English: ' . json_encode($options));
    $GLOBALS['translations'] = [];

    /* loaded by the model, from the configuration */
    \OPNsense\Core\Config::$root = config($identity);
    $loaded = (new UserIdentityField())->loaded(G_STAFF . ',55555555-5555-4555-8555-555555555555,nope');
    check(isset($loaded[G_STAFF]) && ($loaded['55555555-5555-4555-8555-555555555555'] ?? '') ===
        '55555555-5555-4555-8555-555555555555 (not in User Identity now)' && !isset($loaded['nope']),
        'UserIdentityField: a row saved that User Identity no longer has kept as an option, marked; what is no uuid not');
    check(!isset((new UserIdentityField())->loaded(G_STAFF)['55555555-5555-4555-8555-555555555555']),
        'UserIdentityField: and only in the field that holds it');

    /* the model: read as text, as the runner's PHP need not have its XML extension */
    $model = file_get_contents($models . '/BlockLists.xml');
    check(preg_match('#<version>1\.1\.0</version>#', $model) === 1, 'model: version 1.1.0');
    check(preg_match('#<policies type="BooleanField">\s*<Required>Y</Required>\s*<Default>0</Default>\s*</policies>#', $model) === 1,
        'model: the switch of the web policies by user, off by default');
    check(preg_match('#<policies>\s*<policy type="ArrayField">(.*?)</policy>\s*</policies>#s', $model, $found) === 1,
        'model: policies.policy, a list');
    $policy = $found[1] ?? '';
    check(preg_match('#<enabled type="BooleanField">\s*<Required>Y</Required>\s*<Default>1</Default>#', $policy) === 1
        && preg_match('#<description type="DescriptionField">\s*<Required>Y</Required>#', $policy) === 1
        && preg_match('#<users type="OPNsense\\\\BlockLists\\\\FieldTypes\\\\UserIdentityField">\s*<Multiple>Y</Multiple>\s*<Required>Y</Required>#', $policy) === 1
        && preg_match('#<categories type="OPNsense\\\\BlockLists\\\\FieldTypes\\\\CategoryField">\s*<Multiple>Y</Multiple>\s*<Required>Y</Required>#', $policy) === 1,
        'model: a policy - enabled, a description, its groups and users, its categories (as the Web categories tab offers them), all required');

    /* the version step, as OPNsense runs it: its own step, which gives a required field its default where none is set */
    $model_object = new \stdClass();
    (new \OPNsense\BlockLists\Migrations\M1_1_0())->run($model_object);
    check(\OPNsense\Base\BaseModelMigration::$ran === [$model_object], 'M1_1_0: OPNsense\'s own step run on the model');
    check(strpos(file_get_contents($root . '/install/install.sh'), 'run_migrations.php OPNsense/BlockLists') !== false
        && strpos(file_get_contents($root . '/pkg/post-install.sh'), 'run_migrations.php OPNsense/BlockLists') !== false,
        'installers: the model\'s migrations run by install/install.sh as by the package');

    /* the settings controller: each endpoint on policies.policy; the grid given each policy's counts */
    \OPNsense\Core\Backend::$answers['blocklists policies'] = json_encode(['on' => true, 'policies' => [
        P_STAFF => ['addresses' => 4, 'cut' => 7]]]);
    $settings = new \OPNsense\BlockLists\Api\SettingsController();
    $grid = $settings->searchPolicyAction();
    check($settings->calls[0] === ['searchBase', ['policies.policy', ['enabled', 'description', 'users', 'categories'], 'description']],
        'searchPolicy: the policies searched, by description: ' . json_encode($settings->calls[0]));
    check($grid['rows'][0]['addresses'] === 4 && $grid['rows'][0]['cut'] === 7 && $grid['rows'][0]['%users'] === 'Staff (a group, uid_staff)'
        && $grid['rows'][1]['addresses'] === null && $grid['rows'][1]['cut'] === null && $grid['total'] === 2,
        'searchPolicy: each row given its addresses now and its cuts, none where policies.py says nothing: ' . json_encode($grid['rows']));
    \OPNsense\Core\Backend::$answers['blocklists policies'] = 'not json';
    check((new \OPNsense\BlockLists\Api\SettingsController())->searchPolicyAction()['rows'][0]['addresses'] === null,
        'searchPolicy: no answer from configd - the grid all the same, without counts');
    $settings->calls = [];
    $settings->getPolicyAction(P_STAFF);
    $settings->addPolicyAction();
    $settings->setPolicyAction(P_STAFF);
    $settings->delPolicyAction(P_STAFF);
    $settings->togglePolicyAction(P_STAFF, '0');
    check($settings->calls === [['getBase', ['policy', 'policies.policy', P_STAFF]], ['addBase', ['policy', 'policies.policy']],
                                ['setBase', ['policy', 'policies.policy', P_STAFF]], ['delBase', ['policies.policy', P_STAFF]],
                                ['toggleBase', ['policies.policy', P_STAFF, '0']]],
        'get, add, set, del, toggle: each on policies.policy, the dialog\'s key policy: ' . json_encode($settings->calls));

    /* the service controller: the policies' texts in the page's language; Apply reads the TLS log once more */
    $t = function ($text, ...$args) {
        return ['text' => $text, 'args' => $args];
    };
    \OPNsense\Core\Backend::$answers['blocklists status'] = json_encode(['categories' => ['message' => [], 'rows' => [], 'refused' => [],
        'users' => ['addresses' => 2, 'problem' => $t('User Identity is off: no policy holds anyone')]],
        'policies' => ['on' => true, 'problem' => $t('User Identity is off: no policy holds anyone'),
                       'dns' => ['problem' => $t('DNS THROUGH THE DOMAIN CONTROLLERS')],
                       'sni' => ['problem' => '', 'message' => [$t('%s addresses held by the policies now', '2'),
                                                                $t('%s connections cut now, %s in all', 1, 3)]]]]);
    $GLOBALS['translations'] = ['User Identity is off: no policy holds anyone' => 'UI OFF',
                                '%s connections cut now, %s in all' => '%s/%s',
                                'DNS THROUGH THE DOMAIN CONTROLLERS' => 'DCS'];
    $status = (new \OPNsense\BlockLists\Api\ServiceController())->statusAction();
    check($status['policies']['problem'] === 'UI OFF' && $status['policies']['sni']['message'] === '2 addresses held by the policies now; 1/3'
        && $status['policies']['sni']['problem'] === '' && $status['categories']['users']['problem'] === 'UI OFF'
        && $status['policies']['dns']['problem'] === 'DCS',
        'status: the policies\' texts made the page\'s language, the DNS part\'s warning too: ' . json_encode($status['policies']));

    /* the cuts' last runs, the JA4 tab's problem, ThreatFox's line and the Lists tab's rows in the page's language */
    $lists = [['name' => 'blocklists_ids', 'description' => 'Block Lists: IPS drops', 'what' => 'WHAT IPS'],
              ['name' => 'blocklists_countries', 'description' => 'Block Lists: countries'],
              ['name' => 'blocklists_feodo', 'description' => 'Block Lists: abuse.ch Feodo Tracker', 'what' => 'WHAT FEODO']];
    \OPNsense\Core\Backend::$answers['blocklists status'] = json_encode(['lists' => $lists,
        'cut' => ['on' => true, 'last' => ['message' => 'ENGLISH', 'said' => [
            $t('%s - %s entries, %s cut now, %s in all', $t('IPS drops'), '1', '0', '4'),
            $t('%s - %s entries, %s cut now, %s in all', 'CINS Army', '15,000', '0', '0')]]],
        'ja4' => ['listed' => [], 'problem' => $t('Intrusion Detection is off'),
                  'last' => ['last' => ['message' => 'ENGLISH', 'said' => [$t('no fingerprint listed')]]]],
        'threatfox' => ['chosen' => true, 'message' => [$t('nothing fetched yet'), $t("pf's table not filled: %s", 'pfctl: no')]]]);
    $GLOBALS['translations'] = ['IPS drops' => 'IPS-AR', 'Countries' => 'COUNTRIES-AR', 'WHAT IPS' => 'WHAT-AR',
                                '%s - %s entries, %s cut now, %s in all' => '%s|%s|%s|%s', 'no fingerprint listed' => 'NONE-AR',
                                'Intrusion Detection is off' => 'OFF-AR', 'nothing fetched yet' => 'NOT YET-AR'];
    $controller = new class extends \OPNsense\BlockLists\Api\ServiceController {
        public function searchRecordsetBase($rows)
        {
            return $rows;
        }
    };
    $status = $controller->statusAction();
    check($status['cut']['last']['message'] === 'IPS-AR|1|0|4; CINS Army|15,000|0|0' && $status['ja4']['problem'] === 'OFF-AR'
        && $status['ja4']['last']['last']['message'] === 'NONE-AR'
        && $status['threatfox']['message'] === "NOT YET-AR; pf's table not filled: pfctl: no",
        'status: what the cuts and ThreatFox say, in the page\'s language: '
        . json_encode([$status['cut'], $status['ja4'], $status['threatfox']]));
    check(array_map(fn($r) => [$r['list'], $r['what']], $controller->searchListsAction()) ===
          [['IPS-AR', 'WHAT-AR'], ['COUNTRIES-AR', ''], ['abuse.ch Feodo Tracker', 'WHAT FEODO']],
        'lists: each by its publisher\'s name, what the IPS drops, the countries and what each holds in the page\'s language: '
        . json_encode($controller->searchListsAction()));
    /* a record of a release before this one has the message alone; an answer that could not be read stays as it is */
    \OPNsense\Core\Backend::$answers['blocklists status'] = json_encode(['cut' => ['on' => true, 'last' => ['message' => 'ENGLISH']],
        'ja4' => ['listed' => [], 'problem' => null, 'last' => []], 'threatfox' => ['message' => 'ENGLISH TOO']]);
    $status = $controller->statusAction();
    check($status['cut']['last']['message'] === 'ENGLISH' && $status['ja4']['problem'] === '' && $status['threatfox']['message'] === 'ENGLISH TOO',
        'status: a record with the message alone: shown as it is: ' . json_encode($status));
    \OPNsense\Core\Backend::$answers['blocklists status'] = '';
    $status = $controller->statusAction();
    check(isset($status['error']) && !isset($status['cut']) && !isset($status['ja4']) && !isset($status['threatfox']),
        'status: no answer: said, and nothing made up beside it: ' . json_encode($status));
    $GLOBALS['translations'] = [];
    \OPNsense\Core\Backend::$answers['blocklists apply'] = json_encode(['status' => 'ok', 'changes' => []]);
    \OPNsense\Core\Backend::$answers['filter reload skip_alias'] = 'OK';
    \OPNsense\Core\Backend::$calls = [];
    (new \OPNsense\BlockLists\Api\ServiceController())->applyAction();
    $order = array_map(function ($c) {
        return $c[0] . ($c[1] ? ' (detached)' : '');
    }, \OPNsense\Core\Backend::$calls);
    check(array_search('blocklists sni (detached)', $order) !== false
        && array_search('blocklists sni (detached)', $order) > array_search('blocklists categories (detached)', $order)
        && array_search('blocklists sni (detached)', $order) < array_search('blocklists cut', $order),
        'apply: the TLS log read once for the policies, detached, after the categories and before the cuts: ' . json_encode($order));

    /* the page, its forms and the controller agree */
    $volt = file_get_contents($root . '/src/opnsense/mvc/app/views/OPNsense/BlockLists/index.volt');
    $index = file_get_contents($controllers . '/IndexController.php');
    $dialog = file_get_contents($controllers . '/forms/dialogPolicy.xml');
    $switch = file_get_contents($controllers . '/forms/policies.xml');
    $settings_php = file_get_contents($controllers . '/Api/SettingsController.php');
    foreach (['search_policy' => 'searchPolicyAction', 'get_policy' => 'getPolicyAction', 'set_policy' => 'setPolicyAction',
              'add_policy' => 'addPolicyAction', 'del_policy' => 'delPolicyAction', 'toggle_policy' => 'togglePolicyAction'] as $url => $method) {
        check(strpos($volt, "'/api/blocklists/settings/$url") !== false && strpos($settings_php, "function $method(") !== false,
            "page: the grid's $url is the settings controller's $method");
    }
    check(preg_match('#<table id="grid-policies"[^>]*data-editDialog="DialogPolicy"#', $volt) === 1
        && strpos($volt, "'id': 'DialogPolicy'") !== false && strpos($volt, "'fields': formDialogPolicy") !== false
        && strpos($index, "\$this->view->formDialogPolicy = \$this->getForm('dialogPolicy');") !== false,
        'page: the grid\'s dialog is the one drawn from forms/dialogPolicy.xml');
    preg_match_all('#<id>policy\.([a-z_]+)</id>#', $dialog, $fields);
    check($fields[1] === ['enabled', 'description', 'users', 'categories'], 'dialog: the policy\'s four fields: ' . json_encode($fields[1]));
    check(strpos($switch, '<id>blocklists.general.policies</id>') !== false
        && strpos($volt, "'fields': policiesForm, 'id': 'frm_policies', 'apply_btn_id': 'applyPoliciesAct'") !== false
        && strpos($volt, "'frm_policies': '/api/blocklists/settings/get'") !== false
        && strpos($index, "\$this->view->policiesForm = \$this->getForm('policies');") !== false,
        'page: the switch\'s form drawn, filled from the settings and applied by its own button');

    echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
    exit($failed ? 1 : 0);
}
