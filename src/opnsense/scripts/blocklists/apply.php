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
 * Make the firewall's aliases say what the settings say: one URL Table alias for each feed chosen,
 * one GeoIP alias for the countries, named blocklists_<id> and blocklists_countries and owned by this
 * plugin - those names only: an alias of the owner's by another blocklists_ name is his, and is left
 * alone (2026-10-29; every blocklists_* alias was taken for the plugin's before). An alias whose feed
 * is no longer chosen is removed - or, when something else in config.xml still names it or holds its
 * uuid, left in place switched off, so no rule or setting of the owner's is left pointing at nothing.
 * Each feed's alias is given the fetch frequency "Fetch the lists" says, or the floor feeds.json keeps
 * for its list (min_hours) where that is longer - a floor of this plugin's, not always its publisher's
 * (updatefreq.php). An alias made before is given it here too, and at every install and update by
 * fetch-frequency.php, which changes nothing else of the aliases (until 2026-11-16 every alias was
 * fetched once a day).
 * ThreatFox (feeds.json "key": "abuse.ch", 2026-11-17) is no URL table: abuse.ch serves it only with the
 * owner's Auth-Key in the address, as a zipped CSV of ip:port entries, so threatfox.py fetches it and
 * fills its table. Its alias is an external one ("External (advanced)"), whose table OPNsense declares
 * and leaves to the script, and it is made only while an Auth-Key is saved: without one there is
 * nothing to fetch it with, so it is not made - or is removed, as an unchosen list's - and the answer
 * says why.
 * The IPS drops (feeds.json "local": true, ff-10, 2026-11-19) are no list to choose: ids_list.py fills
 * blocklists_ids from what the Intrusion Detection's IPS policy drops, while "Block what the IPS drops"
 * is on. Its alias is an external one, as ThreatFox's, made while that is on and removed (or switched off
 * where something else names it) when it is not.
 * The block rules are not written here: plugins.inc.d/blocklists.inc registers them from these
 * aliases at every filter reload, so they are never among the owner's own rules.
 *
 *   apply.php     print a JSON summary; the page's Apply then reloads the filter and the aliases
 */

require_once('script/load_phalcon.php');
require_once(__DIR__ . '/updatefreq.php');

use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;
use OPNsense\BlockLists\BlockLists;

const PREFIX = 'blocklists_';

$feeds = json_decode((string)@file_get_contents(__DIR__ . '/feeds.json'), true);
if (!is_array($feeds)) {
    /* without the catalogue nothing here knows which aliases are the plugin's, so none is touched */
    echo json_encode(['status' => 'failed', 'changes' => [], 'errors' => ['feeds.json could not be read']]) . "\n";
    exit(0);
}
/* the names this plugin makes, and so owns - the set cut.py, status.py and the rules hook use too */
$owned = [PREFIX . 'countries' => true];
foreach (array_keys($feeds) as $id) {
    $owned[PREFIX . $id] = true;
}
/* config.xml kept from now until it is saved, as OPNsense's own pages keep it: a change another page saves
   meanwhile waits, and is not written over with what was read before it */
Config::getInstance()->lock();
$settings = new BlockLists();
$on = (string)$settings->general->enabled === '1';
$refresh = (string)$settings->general->refresh;
/* an UpdateOnlyTextField: (string) of it is always "", getValue() what is saved - only whether */
$key_saved = $settings->general->threatfox_key->getValue() !== '';

$want = [];
$report = [];
if ($on) {
    foreach (array_filter(explode(',', (string)$settings->general->feeds)) as $id) {
        if (!isset($feeds[$id]) || !is_array($feeds[$id])) {
            continue;
        }
        $feed = $feeds[$id];
        if (($feed['key'] ?? '') === 'abuse.ch') {
            if ($key_saved) {
                $want[PREFIX . $id] = [
                    'type' => 'external', 'content' => '', 'proto' => '', 'updatefreq' => '',
                    'description' => 'Block Lists: ' . $feed['name'],
                ];
            } else {
                $report[] = PREFIX . $id . ': no abuse.ch Auth-Key saved - not made, nothing fetched';
            }
        } elseif (isset($feed['url'])) {
            $want[PREFIX . $id] = [
                'type' => 'urltable', 'content' => $feed['url'], 'proto' => $feed['proto'],
                'updatefreq' => blocklists_updatefreq($feed, $refresh), 'description' => 'Block Lists: ' . $feed['name'],
            ];
        }
    }
    if ((string)($settings->general->ids ?? '0') === '1' && isset($feeds['ids']) && is_array($feeds['ids'])) {
        $want[PREFIX . 'ids'] = [
            'type' => 'external', 'content' => '', 'proto' => '', 'updatefreq' => '',
            'description' => 'Block Lists: ' . $feeds['ids']['name'],
        ];
    }
    $countries = array_filter(explode(',', (string)$settings->general->countries));
    if (!empty($countries)) {
        $want[PREFIX . 'countries'] = [
            'type' => 'geoip', 'content' => implode("\n", $countries), 'proto' => 'IPv4,IPv6',
            'updatefreq' => '', 'description' => 'Block Lists: countries',
        ];
    }
}

$model = new Alias();
/* the text of the configuration the model was read from, for what else names an alias. OPNsense has it whole: its
   reader waits for a save under way. Read from the file here, a save under way would give an empty text, in which
   no rule of the owner's names an alias: it would be removed, not switched off */
$text = (string)Config::getInstance();

foreach (iterator_to_array($model->aliases->alias->iterateItems()) as $uuid => $alias) {
    $name = (string)$alias->name;
    if (!isset($owned[$name]) || isset($want[$name])) {
        continue;
    }
    /*
     * Named once by its own definition, its uuid held once by its own element: any more is somebody
     * else's reference. A rule names an alias; a model's relation field holds its uuid - os-xgs-npu's
     * XGS: Settings does, for the lists it cuts, and such an alias was removed here until 2026-10-29,
     * leaving that setting holding nothing.
     */
    $named = preg_match_all('/\b' . preg_quote($name, '/') . '\b/', $text) > 1;
    $held = substr_count($text, (string)$uuid) > 1;
    if ($named || $held) {
        $alias->enabled = '0';
        $report[] = $name . ': no longer chosen, but named elsewhere in the configuration - switched off, not removed';
    } else {
        $model->aliases->alias->del($uuid);
        $report[] = $name . ': removed';
    }
}

foreach ($want as $name => $values) {
    $node = $model->getByName($name);
    if ($node === null) {
        $node = $model->aliases->alias->Add();
        $node->name = $name;
        $report[] = $name . ': added';
    } else {
        $report[] = $name . ': kept';
    }
    $node->enabled = '1';
    $node->counters = '1';
    foreach ($values as $field => $value) {
        $node->$field = $value;
    }
}

$messages = [];
foreach ($model->performValidation() as $message) {
    $messages[] = $message->getField() . ': ' . $message->getMessage();
}
if (!empty($messages)) {
    echo json_encode(['status' => 'failed', 'changes' => [], 'errors' => $messages]) . "\n";
    exit(0);
}
$model->serializeToConfig();
Config::getInstance()->save();
echo json_encode(['status' => 'ok', 'changes' => $report]) . "\n";
