<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-blocklists (https://github.com/AbdelmonemAwad/os-blocklists). These lines bind every
 * copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
 * a translation into any human or programming language, a rewording, a restructuring or a rewrite,
 * and anything an automated system - a machine-learning model, a code or text generator - produces
 * with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
 *
 * What the page's Apply answers (Api/ServiceController.php, applyAction()): a filter reload that ended with an
 * error or gave no answer, one whose rules pf refused - configd's answer is "OK" then too, and OPNsense's
 * filter.inc leaves what pf said in /tmp/rules.debug.error - and a list pf did not take into its table, as
 * OPNsense's alias updater says it, each said among the errors, with every other step done all the same; and
 * nothing said of an older refusal, of one before the firewall was disabled, of what OPNsense says of an alias
 * of ports by URL in /tmp/rules.error, or of an alias of the owner's. The controller is run from a copy in
 * which the file is in a folder of the test's; OPNsense's classes are stood in for. No OPNsense needed:
 *
 *   php tools/test-apply.php
 */

namespace OPNsense\Base {
    class ApiControllerBase
    {
        public $request;

        public function __construct()
        {
            $this->request = new \TestRequest();
        }
    }
}

namespace OPNsense\Core {
    /* configd: each call recorded; what a command answers is a text, or a function that gives one */
    class Backend
    {
        public static $calls = [];
        public static $answers = [];

        public function configdRun($command, $detach = false)
        {
            self::$calls[] = $command;
            $answer = self::$answers[$command] ?? '';
            return $detach ? null : ($answer instanceof \Closure ? $answer() : $answer);
        }
    }
}

namespace OPNsense\BlockLists\Api {
    function gettext($text)
    {
        return $text;
    }
}

namespace {
    class TestRequest
    {
        public static $post = true;

        public function isPost()
        {
            return self::$post;
        }
    }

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

    $tmp = sys_get_temp_dir() . '/blocklists-apply-' . getmypid();
    mkdir($tmp, 0700, true);
    $source = file_get_contents(dirname(__DIR__) .
        '/src/opnsense/mvc/app/controllers/OPNsense/BlockLists/Api/ServiceController.php');
    check(substr_count($source, "'/tmp/rules.debug.error'") === 1, 'the controller names the file once');
    file_put_contents($tmp . '/controller.php', str_replace("'/tmp/rules.", "'" . $tmp . '/rules.', $source));
    require $tmp . '/controller.php';

    /* a file written so many seconds ago, or away */
    function written($name, $ago, $text = '')
    {
        global $tmp;
        if ($ago === null) {
            @unlink($tmp . '/' . $name);
        } else {
            file_put_contents($tmp . '/' . $name, $text);
            touch($tmp . '/' . $name, time() - $ago);
        }
        clearstatcache();
    }

    /* OPNsense's filter reload: the rules written and given to pf, which takes them, or says why not */
    function reload($refused = '')
    {
        written('rules.debug', 0, "block drop in log quick\n");
        written('rules.debug.error', $refused === '' ? null : 0, $refused);
        if ($refused !== '') {
            written('rules.error', 0, 'There were error(s) loading the rules: ' . $refused);
        }
        return 'OK';
    }

    /* an Apply: configd's answers given, those that matter as they are where all is well */
    function apply($answers = [])
    {
        \OPNsense\Core\Backend::$calls = [];
        \OPNsense\Core\Backend::$answers = $answers + [
            'blocklists apply' => json_encode(['status' => 'ok', 'changes' => ['blocklists_feodo: added']]),
            'filter reload skip_alias' => fn() => reload(),
            'template reload OPNsense/Filter' => 'OK',
            'filter refresh_aliases' => json_encode(['status' => 'ok']),
            'blocklists cut' => json_encode(['message' => 'nothing to cut']),
            'blocklists ja4' => json_encode(['message' => 'no fingerprint']),
        ];
        return (new \OPNsense\BlockLists\Api\ServiceController())->applyAction();
    }

    $steps = ['blocklists apply', 'filter reload skip_alias', 'template reload OPNsense/Filter',
        'filter refresh_aliases', 'blocklists threatfox', 'blocklists categories', 'blocklists ids', 'blocklists sni',
        'blocklists cut', 'blocklists ja4'];
    /* the answer's status and errors; every step done, in its order; the changes and the cuts' answers in it */
    function said($answer, $what)
    {
        global $steps;
        $calls = \OPNsense\Core\Backend::$calls;
        check($calls === $steps, "$what: every step done, in order: " . json_encode($calls));
        check(($answer['changes'] ?? null) === ['blocklists_feodo: added']
            && isset($answer['cut']['message'], $answer['ja4']['message']),
            "$what: the changes and what the cuts said, still in the answer");
        return [$answer['status'] ?? null, $answer['errors'] ?? null];
    }

    check(said(apply(), 'all well') === ['ok', null], 'all well: ok, no error: ' . json_encode(apply()));

    $got = said(apply(['filter reload skip_alias' => 'Error (1)']), 'a reload that failed');
    check($got === ['failed', ['Filter reload did not finish. Error (1)']],
        'a reload that failed: said, with its answer: ' . json_encode($got));
    $got = said(apply(['filter reload skip_alias' => '']), 'a reload without an answer');
    check($got === ['failed', ['Filter reload did not finish.']],
        'a reload without an answer, configd away or two minutes over: said: ' . json_encode($got));

    $why = '/tmp/rules.debug:187: syntax error';
    $got = said(apply(['filter reload skip_alias' => fn() => reload($why)]), 'rules pf refused');
    check($got === ['failed', ['Filter reload did not finish. (last rule set refused by pf)']],
        'rules pf refused, "OK" all the same: said: ' . json_encode($got));

    written('rules.debug', 200);
    written('rules.debug.error', 190, $why);
    written('rules.error', 190, $why);
    check(said(apply(), 'an older refusal') === ['ok', null], 'an older refusal, these rules taken: nothing said');
    written('rules.debug.error', 190, $why);
    check(said(apply(['filter reload skip_alias' => 'OK']), 'the firewall disabled') === ['ok', null],
        'the firewall disabled since a refusal, no rules written: nothing said');
    foreach (['rules.debug', 'rules.debug.error', 'rules.error'] as $name) {
        written($name, null);
    }
    check(said(apply(['filter reload skip_alias' => 'OK']), 'no rules file') === ['ok', null],
        'no rules file at all: nothing said');
    $got = said(apply(['filter reload skip_alias' => function () {
        written('rules.error', 0, 'URL port aliases types not supported [ports_by_url]');
        return reload();
    }]), 'an alias of ports by URL');
    check($got === ['ok', null], 'what OPNsense says of an alias of ports by URL, these rules taken: nothing said: '
        . json_encode($got));
    $got = said(apply(['filter reload skip_alias' => function () {
        reload();
        written('rules.debug.error', 0);
        return 'OK';
    }]), 'another reload begun');
    check($got === ['ok', null], 'another reload just begun, pf still reading its rules: nothing said: ' . json_encode($got));

    $full = 'Error loading alias [blocklists_countries]: Cannot allocate memory. {current_size: 0, new_size: 250000}';
    $mine = 'Error loading alias [my_blocklists_x]: Cannot allocate memory. {current_size: 0, new_size: 9}';
    $got = said(apply(['filter refresh_aliases' => json_encode(['status' => 'error', 'messages' => [$mine, $full]])]),
        'a list with no room');
    check($got === ['failed', [$full]],
        'a list pf did not take: said as OPNsense says it, an alias of the owner\'s not: ' . json_encode($got));
    $empty = ['no answer' => '', 'an error of the updater' => 'Execute error',
        'no message' => '{"status": "ok", "messages": []}'];
    foreach ($empty as $what => $none) {
        check(said(apply(['filter refresh_aliases' => $none]), $what) === ['ok', null],
            "the aliases' refresh, $what: nothing said");
    }
    $answers = ['filter reload skip_alias' => 'Error (1)', 'filter refresh_aliases' => json_encode(['messages' => [$full]])];
    $got = said(apply($answers), 'both');
    check($got === ['failed', ['Filter reload did not finish. Error (1)', $full]],
        'both: both said: ' . json_encode($got));

    $refused = ['status' => 'failed', 'changes' => [], 'errors' => ['aliases.alias.name: not a name']];
    $got = apply(['blocklists apply' => json_encode($refused)]);
    check($got === $refused && \OPNsense\Core\Backend::$calls === ['blocklists apply'],
        'the aliases not made: apply.php\'s answer as it is, the filter not reloaded');
    TestRequest::$post = false;
    check(apply() === ['status' => 'failed'] && \OPNsense\Core\Backend::$calls === [], 'not a POST: nothing done');

    array_map('unlink', glob($tmp . '/*'));
    rmdir($tmp);
    echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
    exit($failed ? 1 : 0);
}
