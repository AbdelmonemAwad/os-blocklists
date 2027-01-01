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
 */

namespace OPNsense\BlockLists\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\BlockLists\BlockLists;
use OPNsense\Core\Backend;

class ServiceController extends ApiControllerBase
{
    /* what pf said of the rules the last filter reload gave it: OPNsense takes it away once pf took them */
    private const REFUSED = '/tmp/rules.debug.error';

    private function json($action)
    {
        $result = json_decode((new Backend())->configdRun('blocklists ' . $action), true);
        return is_array($result) ? $result : ['error' => gettext('No answer could be read.')];
    }

    /**
     * a msgid of categories.json (a category's name or description) or of feeds.json (what a list holds)
     * translated, or '' kept ''
     */
    private function catalogued($text)
    {
        $text = (string)$text;
        return $text === '' ? '' : gettext($text);
    }

    /**
     * the page's status; each line a script says of itself made a text of the page's language (BlockLists::text())
     */
    public function statusAction()
    {
        $status = $this->json('status');
        $status['rules'] = BlockLists::text($status['rules'] ?? '');
        /* the cuts' last runs: `said` is the line for the page, `message` the same as English - and alone in a
           record written before a release that says it, until the minute's run writes the next */
        if (is_array($status['cut']['last']['said'] ?? null)) {
            $status['cut']['last']['message'] = BlockLists::text($status['cut']['last']['said']);
        }
        if (is_array($status['ja4'] ?? null)) {
            $status['ja4']['problem'] = BlockLists::text($status['ja4']['problem'] ?? '');
            if (is_array($status['ja4']['last']['last']['said'] ?? null)) {
                $status['ja4']['last']['last']['message'] = BlockLists::text($status['ja4']['last']['last']['said']);
            }
        }
        if (is_array($status['threatfox'] ?? null)) {
            $status['threatfox']['message'] = BlockLists::text($status['threatfox']['message'] ?? '');
        }
        if (isset($status['categories']) && is_array($status['categories'])) {
            $status['categories']['message'] = BlockLists::text($status['categories']['message'] ?? []);
            unset($status['categories']['rows'], $status['categories']['refused']);
        }
        if (isset($status['ids']) && is_array($status['ids'])) {
            $status['ids']['message'] = BlockLists::text($status['ids']['message'] ?? []);
            $status['ids']['problem'] = BlockLists::text($status['ids']['problem'] ?? '');
        }
        /* the web policies by user (2026-11-19): why no one is held, why the DNS part most likely holds no
           domain member, the cut by server name's line, and the DNS part's, which categories.py keeps */
        if (isset($status['policies']) && is_array($status['policies'])) {
            $status['policies']['problem'] = BlockLists::text($status['policies']['problem'] ?? '');
            $dns = is_array($status['policies']['dns'] ?? null) ? $status['policies']['dns'] : [];
            $status['policies']['dns'] = ['problem' => BlockLists::text($dns['problem'] ?? '')];
            $sni = is_array($status['policies']['sni'] ?? null) ? $status['policies']['sni'] : [];
            $status['policies']['sni'] = [
                'problem' => BlockLists::text($sni['problem'] ?? ''),
                'message' => BlockLists::text($sni['message'] ?? []),
            ];
        }
        if (isset($status['categories']['users']) && is_array($status['categories']['users'])) {
            $status['categories']['users']['problem'] = BlockLists::text($status['categories']['users']['problem'] ?? '');
        }
        return $status;
    }

    public function seenAction()
    {
        return $this->json('seen');
    }

    /**
     * the Lists tab's grid: each alias this plugin owns, as the status script reads it
     */
    public function searchListsAction()
    {
        $rows = [];
        foreach (($this->json('status')['lists'] ?? []) as $list) {
            $name = (string)($list['name'] ?? '');
            $proto = (string)($list['proto'] ?? '');
            $rows[] = [
                'name' => $name,
                /* a publisher's list by its own name; what the IPS drops and the countries by a text translated */
                'list' => $name === 'blocklists_ids' ? gettext('IPS drops') :
                    ($name === 'blocklists_countries' ? gettext('Countries') :
                        preg_replace('/^Block Lists: /', '', (string)($list['description'] ?? ''))),
                'what' => $this->catalogued($list['what'] ?? ''),
                'terms' => (string)($list['terms'] ?? ''),
                'proto' => $proto !== '' ? $proto : 'IPv4, IPv6',
                'enabled' => !empty($list['enabled']),
                'loaded' => !empty($list['loaded']),
                'entries' => isset($list['entries']) ? (int)$list['entries'] : null,
                'in_blocked' => isset($list['in_blocked']) ? (int)$list['in_blocked'] : null,
                'out_blocked' => isset($list['out_blocked']) ? (int)$list['out_blocked'] : null,
            ];
        }
        return $this->searchRecordsetBase($rows, ['name', 'list', 'what', 'proto']);
    }

    /**
     * the DNS tab's grid: the block lists of OPNsense's Unbound, as the status script reads them
     */
    public function searchDnsAction()
    {
        $rows = [];
        foreach (($this->json('status')['dns']['lists'] ?? []) as $index => $list) {
            $rows[] = [
                'id' => (string)$index,
                'enabled' => !empty($list['enabled']),
                'description' => (string)($list['description'] ?? ''),
                'types' => count($list['types'] ?? []),
                'urls' => (int)($list['urls'] ?? 0),
            ];
        }
        return $this->searchRecordsetBase($rows, ['description']);
    }

    /**
     * the Web categories tab's grid: every category offered, chosen or not, as the status script reads it
     * (scripts/blocklists/categories.py, page()) - its names, the memory they would take in Unbound (an
     * estimate), its state, and why one cannot be chosen
     */
    public function searchCategoriesAction()
    {
        $rows = [];
        foreach (($this->json('status')['categories']['rows'] ?? []) as $row) {
            $rows[] = [
                'id' => (string)($row['id'] ?? ''),
                'name' => $this->catalogued($row['name'] ?? ''),
                'description' => $this->catalogued($row['description'] ?? ''),
                'use' => ($row['use'] ?? '') === 'allow' ? 'allow' : 'block',
                'names' => isset($row['names']) ? (int)$row['names'] : null,
                'approximate' => !empty($row['approximate']),
                'counted' => !empty($row['counted']),
                'memory' => isset($row['memory']) ? (int)$row['memory'] : null,
                'refused' => BlockLists::text($row['refused'] ?? ''),
                'chosen' => !empty($row['chosen']),
                'applied' => !empty($row['applied']),
                /* named by a web policy by user and not chosen for every client (2026-11-19) */
                'policy' => !empty($row['policy']),
                'state' => BlockLists::text($row['state'] ?? ''),
            ];
        }
        return $this->searchRecordsetBase($rows, ['id', 'name', 'description', 'state']);
    }

    /**
     * The Lookup tab (2026-11-19): every place of the block lists that holds a name or an address -
     * this plugin's pf tables for an address; the web categories applied and Unbound's blocklist data
     * for a name (scripts/blocklists/lookup.py). Read only. The query is checked here before it goes
     * anywhere - an address, or a host name - and again by the script; configd hands it over quoted.
     */
    public function lookupAction()
    {
        if (!$this->request->isPost()) {
            return ['error' => 'POST only'];
        }
        $query = trim((string)$this->request->getPost('query'));
        $host = '/^(?=.{1,253}\.?$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?' .
            '(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$/D';
        if ($query === '' || strlen($query) > 254 ||
            (filter_var($query, FILTER_VALIDATE_IP) === false && !preg_match($host, $query))) {
            return ['error' => gettext('Enter a name, such as example.com, or an address.')];
        }
        $result = json_decode((new Backend())->configdpRun('blocklists lookup', [$query]), true);
        if (!is_array($result)) {
            return ['error' => gettext('No answer could be read.')];
        }
        /* the script's texts in the page's language: its errors, and the categories' names */
        if (isset($result['error'])) {
            $result['error'] = BlockLists::text($result['error']);
        }
        foreach (['tables', 'categories', 'unbound'] as $part) {
            if (isset($result[$part]['errors']) && is_array($result[$part]['errors'])) {
                $result[$part]['errors'] = array_map([BlockLists::class, 'text'], $result[$part]['errors']);
            }
        }
        foreach (($result['categories']['held'] ?? []) as $i => $held) {
            $result['categories']['held'][$i]['name'] = $this->catalogued($held['name'] ?? '');
        }
        foreach (($result['tables']['held'] ?? []) as $i => $held) {
            $result['tables']['held'][$i]['list'] = BlockLists::text($held['list'] ?? '');
        }
        return $result;
    }

    /**
     * the IPS drops tab's grid (ff-10, 2026-11-19): each address held, when its first and last drop were,
     * until when it is held, and the signature that dropped it last (scripts/blocklists/ids_list.py --list)
     */
    public function searchIdsAction()
    {
        $rows = [];
        foreach (($this->json('ids_entries')['entries'] ?? []) as $entry) {
            $rows[] = [
                'address' => (string)($entry['address'] ?? ''),
                'at' => (string)($entry['at'] ?? ''),
                'last' => (string)($entry['last'] ?? ''),
                'until' => (string)($entry['until'] ?? ''),
                'sid' => isset($entry['sid']) ? (int)$entry['sid'] : null,
                'msg' => (string)($entry['msg'] ?? ''),
                'count' => (int)($entry['count'] ?? 0),
            ];
        }
        return $this->searchRecordsetBase($rows, ['address', 'msg']);
    }

    /**
     * One address taken out of what the IPS drops now - the grid's button. Checked here as an address
     * before configd sees it, and again by the script.
     */
    public function idsRemoveAction()
    {
        if (!$this->request->isPost()) {
            return ['error' => 'POST only'];
        }
        $address = trim((string)$this->request->getPost('address'));
        if (filter_var($address, FILTER_VALIDATE_IP) === false) {
            return ['removed' => false, 'message' => gettext('not an address')];
        }
        $result = json_decode((new Backend())->configdpRun('blocklists ids_remove', [$address]), true);
        if (!is_array($result)) {
            return ['removed' => false, 'message' => gettext('No answer could be read.')];
        }
        $result['message'] = BlockLists::text($result['message'] ?? '');
        return $result;
    }

    /**
     * the JA4 tab's grid: the fingerprints in the IDS's TLS log now, the most frequent first
     */
    public function searchSeenAction()
    {
        $rows = [];
        foreach (($this->json('seen')['seen'] ?? []) as $seen) {
            $rows[] = [
                'ja4' => (string)($seen['ja4'] ?? ''),
                'connections' => (int)($seen['connections'] ?? 0),
                'last' => (string)($seen['last'] ?? ''),
            ];
        }
        return $this->searchRecordsetBase($rows);
    }

    /**
     * the aliases from the settings just saved, then the filter (which registers the rules) and the
     * aliases (which fetches the lists) reloaded the way Firewall: Aliases reloads them, ThreatFox's
     * list fetched in the background (threatfox.py --apply: a download may take minutes, and Apply
     * does not wait for it), the web categories fetched and applied to Unbound in the background too
     * (categories.py --apply, 2026-11-19, which gives Unbound the web policies by user too), what the IPS
     * drops read once (ids_list.py, the alias it fills just made or removed), the cut by server name of the
     * web policies by user read once (sni_cut.py, 2026-11-19) in the background, then a first round of
     * cutting. A filter reload that did not load, and a list of the plugin's pf did not take into its table,
     * are said among the errors; every other step is done all the same.
     */
    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $result = json_decode($backend->configdRun('blocklists apply'), true);
        if (!is_array($result) || ($result['status'] ?? '') !== 'ok') {
            return is_array($result) ? $result : ['status' => 'failed'];
        }
        $undone = [$this->reloadFilter($backend)];
        $backend->configdRun('template reload OPNsense/Filter');
        /* OPNsense's alias updater says what pf refused to load - a list that finds no room in its tables - as
           OPNsense's own page of aliases shows it. It says nothing where another run of it goes on, or after two
           minutes: then the lists are still being fetched. */
        $loaded = json_decode((string)$backend->configdRun('filter refresh_aliases'), true);
        foreach ((array)($loaded['messages'] ?? []) as $message) {
            if (strpos((string)$message, '[blocklists_') !== false) {
                $undone[] = (string)$message;
            }
        }
        $backend->configdRun('blocklists threatfox', true);
        $backend->configdRun('blocklists categories', true);
        $backend->configdRun('blocklists ids', true);
        $backend->configdRun('blocklists sni', true);
        $result['cut'] = json_decode($backend->configdRun('blocklists cut'), true);
        $result['ja4'] = json_decode($backend->configdRun('blocklists ja4'), true);
        $undone = array_values(array_filter($undone));
        if (!empty($undone)) {
            $result['status'] = 'failed';
            $result['errors'] = $undone;
        }
        return $result;
    }

    /**
     * The filter reloaded, so the rules of the aliases just made are pf's: '' where pf took them, else what to
     * say. configd answers "OK", or "Error" and the status of the script it ran, and nothing where it is away
     * or the reload took over two minutes. "OK" is the answer too where pf refused the rules: OPNsense then
     * loads those before them again and leaves REFUSED where it is (filter.inc). One from before this reload
     * says nothing of it - with the firewall disabled none is written - nor does an empty one, that of another
     * reload just begun. /tmp/rules.error is not asked: OPNsense writes it of an alias of ports by URL too.
     */
    private function reloadFilter(Backend $backend)
    {
        $began = time();
        $answer = trim((string)$backend->configdRun('filter reload skip_alias'));
        if (strpos($answer, 'OK') !== 0) {
            return trim(gettext('Filter reload did not finish.') . ' ' . $answer);
        }
        clearstatcache();
        if (is_file(self::REFUSED) && filesize(self::REFUSED) > 0 && filemtime(self::REFUSED) >= $began) {
            return gettext('Filter reload did not finish.') . ' (' . gettext('last rule set refused by pf') . ')';
        }
        return '';
    }
}
