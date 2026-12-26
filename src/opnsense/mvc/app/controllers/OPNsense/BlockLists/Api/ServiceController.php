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
    private function json($action)
    {
        $result = json_decode((new Backend())->configdRun('blocklists ' . $action), true);
        return is_array($result) ? $result : ['error' => gettext('No answer could be read.')];
    }

    /**
     * a msgid of categories.json (a category's name or description) translated, or '' kept ''
     */
    private function catalogued($text)
    {
        $text = (string)$text;
        return $text === '' ? '' : gettext($text);
    }

    /**
     * the page's status; the web categories' line made a text of the page's language (BlockLists::text())
     */
    public function statusAction()
    {
        $status = $this->json('status');
        $status['rules'] = BlockLists::text($status['rules'] ?? '');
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
            $proto = (string)($list['proto'] ?? '');
            $rows[] = [
                'name' => (string)($list['name'] ?? ''),
                /* a publisher's list by its own name; what the IPS drops (ff-10) by a text translated */
                'list' => ($list['name'] ?? '') === 'blocklists_ids' ? gettext('IPS drops') :
                    preg_replace('/^Block Lists: /', '', (string)($list['description'] ?? '')),
                'what' => (string)($list['what'] ?? ''),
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
     * cutting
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
        $backend->configdRun('filter reload skip_alias');
        $backend->configdRun('template reload OPNsense/Filter');
        $backend->configdRun('filter refresh_aliases');
        $backend->configdRun('blocklists threatfox', true);
        $backend->configdRun('blocklists categories', true);
        $backend->configdRun('blocklists ids', true);
        $backend->configdRun('blocklists sni', true);
        $result['cut'] = json_decode($backend->configdRun('blocklists cut'), true);
        $result['ja4'] = json_decode($backend->configdRun('blocklists ja4'), true);
        return $result;
    }
}
