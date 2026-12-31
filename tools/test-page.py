#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-blocklists (https://github.com/AbdelmonemAwad/os-blocklists). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""The page's script (index.volt), run under node with a stand-in for jQuery and OPNsense's page helpers -
the Web policies tab (2026-11-19) above all: its lines drawn from a status as status.py and the service
controller give it (on, off, User Identity not installed, a reason no one is held, the TLS log without the
server name, domain members most likely asking their domain controllers, addresses over Unbound's cap),
its grid's endpoints and formatters (a list field shown by its labels, the counts), the Web categories
grid's state of a category a policy alone names, and the Lookup tab naming the policies by user once, never
their addresses. Then what the tab, the switch's help and the page's privilege tell the owner (texts()).
The fields that hold a list typed in are made ready once their forms are filled: a bare list takes no typing.
The empty lines of the grids the page edits or the status call does not count - the web policies, the IPS
drops and the fingerprints seen - from each load of their own grid: none, a search that found none, a row,
none again, a call that failed. And the page's standard (layout()): one line of context on a tab, its
explanations hidden until full help is on, and a switch on each tab that has them. A request that failed: the
status's cards say so, and each Apply says that nothing was applied, or what of it was not done.
The template's texts are put in as their English msgids. No OPNsense, no browser:

    python3 tools/test-page.py

node is needed (GitHub's runners have it); without it this says so and fails.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VOLT = os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'views', 'OPNsense', 'BlockLists', 'index.volt')
FORMS = os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'controllers', 'OPNsense', 'BlockLists', 'forms')
LANG = re.compile(r"\{\{\s*lang\._\('((?:[^'\\]|\\.)*)'\)\s*\}\}")

# jQuery, OPNsense's page helpers and the DOM, as far as the page's script uses them: elements by id,
# made from a tag, with their text, class, attributes, shown or hidden, children; what each grid and
# request was given recorded in R
HARNESS = r'''
const R = {grids: {}, requests: [], handlers: {}, timers: 0};
const registry = {};
function decode(v) {
    return String(v).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#039;/g, "'").replace(/&amp;/g, '&');
}
class El {
    constructor(tag, id) { this.tag = tag; this.id = id || null; this.cls = ''; this.attrs = {}; this.value = '';
        this.textValue = null; this.children = []; this.shown = true; this.props = {}; this.handlers = {}; }
    getText() { return (this.textValue || '') + this.children.map(c => c.getText()).join(''); }
}
function byId(id) { if (!registry[id]) { registry[id] = new El('div', id); } return registry[id]; }
function make(html) {
    const tag = (html.match(/^<(\w+)/) || [])[1] || 'div';
    const el = new El(tag);
    const cls = html.match(/class="([^"]*)"/);
    if (cls) { el.cls = cls[1]; }
    const id = html.match(/id="([^"]*)"/);
    if (id) { el.id = id[1]; registry[id[1]] = el; }
    return el;
}
class Q {
    constructor(els) { this.els = els; }
    each(fn) { this.els.forEach(fn); return this; }
    empty() { return this.each(e => { e.children = []; e.textValue = null; }); }
    append(x) { return this.each(e => { (x instanceof Q ? x.els : [x]).forEach(c => e.children.push(c)); }); }
    addClass(c) { return this.each(e => { e.cls = (e.cls + ' ' + c).trim(); }); }
    removeClass() { return this; }
    attr(name, v) {
        if (v === undefined) { return this.els.length ? (name === 'class' ? this.els[0].cls : this.els[0].attrs[name]) : undefined; }
        return this.each(e => { if (name === 'class') { e.cls = v; } else { e.attrs[name] = v; } });
    }
    text(v) {
        if (v === undefined) { return this.els.map(e => e.getText()).join(''); }
        return this.each(e => { e.textValue = String(v); e.children = []; });
    }
    html(v) {
        if (v === undefined) { return this.els.length ? this.els[0].textValue : ''; }
        return this.each(e => { e.textValue = decode(v); e.children = []; });
    }
    toggle(show) { return this.each(e => { e.shown = show === undefined ? !e.shown : !!show; }); }
    show() { return this.toggle(true); }
    hide() { return this.toggle(false); }
    prop(name, v) { if (v === undefined) { return this.els.length ? this.els[0].props[name] : undefined; }
        return this.each(e => { e.props[name] = v; }); }
    val(v) { if (v === undefined) { return this.els.length ? this.els[0].value : ''; } return this.each(e => { e.value = v; }); }
    click(fn) { return this.on('click', fn); }
    on(event, a, b) { const fn = b || a; return this.each(e => { e.handlers[event] = fn; R.handlers[(e.id || e.tag) + ':' + event] = fn; }); }
    tab() { return this; }
    insertAfter() { return this; }
    selectpicker() { return this; }
    bootgrid(what) { return this.each(e => { R.requests.push('reload ' + e.id); }); }
    UIBootgrid(options) { return this.each(e => { R.grids[e.id] = options; }); }
}
function $(x) {
    if (x instanceof El) { return new Q([x]); }
    if (x === document) { return {ready: fn => fn()}; }
    if (typeof x === 'string' && x[0] === '#') { return new Q([byId(x.slice(1))]); }
    if (typeof x === 'string' && x[0] === '<') { return new Q([make(x)]); }
    return new Q([]);
}
$.each = function (list, fn) { (list || []).forEach((v, i) => fn(i, v)); };
const document = {getElementById: byId, createTextNode: t => { const e = new El('text'); e.textValue = String(t); return e; }};
const window = {location: {hash: ''}};
const history = {pushState() {}};
function setTimeout() { R.timers++; }
function ajaxGet(url, data, cb) { R.requests.push('get ' + url); R.status = cb; }
function ajaxCall(url, data, cb) { R.requests.push('call ' + url + ' ' + JSON.stringify(data)); R.call = cb; }
function mapDataToFormUI(map) { R.forms = map; return {done: fn => { R.filled = true; fn(); }}; }
function formatTokenizersUI() { R.tokenizers = (R.tokenizers || 0) + (R.filled ? 1 : 0); }
function saveFormToEndpoint(url, form, cb) { R.requests.push('save ' + form); cb(); }
'''

TESTS = r'''
const out = {tokenizers: R.tokenizers || 0};
function line(id) { return {text: byId(id).getText(), shown: byId(id).shown}; }
const base = {
    enabled: true, lists: [], dns: {enabled: true, lists: []}, countries: [], geoip_source: false,
    ja4: {listed: [], problem: null, last: {}}, cut: {on: true, last: {}}, project: {installed: false},
    threatfox: {chosen: false, key: false, message: ''}, ids: {on: false},
    categories: {chosen: [], applied: [], unbound: true, names: 0, memory: 0, message: 'no category chosen',
                 users: {addresses: 5, entries: 5, memory: 4100, changed: '2026-11-19 10:00 UTC', pending: false}},
    policies: {on: true, switch: true, policies: 2, enabled: 2, identity: {installed: true, enabled: true, groups: 2, users: 1},
               problem: '', addresses: 5, left_out: {}, dns: {problem: ''},
               sni: {problem: '', message: '5 addresses held by the policies now; 3 connections cut now, 3 in all'}}
};
const copy = v => JSON.parse(JSON.stringify(v));
R.status(copy(base));
out.on = {held: line('bl-pol-held'), dns: line('bl-pol-dns'), sni: line('bl-pol-sni'), identity: line('bl-pol-identity'),
          problem: line('bl-pol-problem'), sniProblem: line('bl-pol-sni-problem'), dnsProblem: line('bl-pol-dns-problem')};
let s = copy(base);
s.policies.on = false;
R.status(s);
out.off = {held: line('bl-pol-held'), dns: line('bl-pol-dns'), sni: line('bl-pol-sni')};
s = copy(base);
s.policies.identity.installed = false;
s.policies.problem = 'User Identity (os-useridentity) is not installed: no policy holds anyone';
R.status(s);
out.missing = {identity: line('bl-pol-identity'), problem: line('bl-pol-problem')};
s = copy(base);
s.policies.problem = 'User Identity is off: no policy holds anyone';
s.policies.sni.problem = 'the TLS log of the Intrusion Detection has no server name';
s.policies.dns.problem = 'no Query Forwarding of Unbound DNS goes to the domain controllers of User Identity';
s.categories.users.pending = true;
s.categories.unbound = false;
R.status(s);
out.problems = {problem: line('bl-pol-problem'), sniProblem: line('bl-pol-sni-problem'), dns: line('bl-pol-dns'),
                dnsProblem: line('bl-pol-dns-problem')};
s.policies.on = false;
R.status(s);
out.problemsOff = {dnsProblem: line('bl-pol-dns-problem')};
s = copy(base);
s.categories.users.over = 3;
s.categories.users.cap = 2048;
R.status(s);
out.over = {dns: line('bl-pol-dns')};
s = copy(base);
delete s.policies;
R.status(s);
out.none = {identity: line('bl-pol-identity'), held: line('bl-pol-held')};

const grid = R.grids['grid-policies'];
out.grid = {search: grid.search, get: grid.get, set: grid.set, add: grid.add, del: grid.del, toggle: grid.toggle,
            wrap: grid.options.formatters.wrap({id: 'users'}, {users: 'aaa', '%users': 'Staff (a group, uid_staff)'}),
            wrapRaw: grid.options.formatters.wrap({id: 'description'}, {description: 'Staff'}),
            wrapEmpty: grid.options.formatters.wrap({id: 'categories'}, {categories: ''}),
            number: grid.options.formatters.number({id: 'addresses'}, {addresses: 1234}),
            numberNone: grid.options.formatters.number({id: 'cut'}, {cut: null})};
const cats = R.grids['grid-categories'].options.formatters;
out.categories = {policyState: cats.state({id: 'state'}, {policy: true, chosen: false, refused: '', state: '2 names, fetched x'}),
                  policyMark: cats.category({id: 'name'}, {policy: true, chosen: false, refused: '', name: 'Games', id: 'games', description: ''}),
                  notChosen: cats.state({id: 'state'}, {policy: false, chosen: false, refused: ''})};
out.forms = R.forms;

byId('bl-lookup-query').value = 'www.casino.example';
R.handlers['bl-lookup-form:submit']({preventDefault() {}});
R.call({query: 'www.casino.example', kind: 'name', found: 4,
        categories: {held: [{id: 'gambling', name: 'Gambling', entry: 'casino.example', exception: '', policy: true}], errors: []},
        unbound: {held: [{mine: true, users: true, entry: 'casino.example', wildcard: true, passes: false, description: 'Block Lists: web policies by user, gambling (IPv4)'},
                         {mine: true, users: true, entry: 'casino.example', wildcard: true, passes: false, description: 'Block Lists: web policies by user, gambling (IPv6)'},
                         {mine: false, description: 'Office'}], errors: []}});
out.lookup = byId('bl-lookup-result').children.map(c => c.tag === 'ul' ? c.children.map(li => li.getText()) : c.getText());

R.handlers['applyPoliciesAct:click'].call(byId('applyPoliciesAct'));
R.call({status: 'ok', changes: []});
out.apply = {requests: R.requests.filter(r => r.startsWith('save') || r.startsWith('call /api/blocklists/service/apply')),
             result: line('bl-pol-result'), timers: R.timers};
/* the empty lines: from each load of a grid's own, after an add, a delete or a take-out too */
R.handlers['seenAct:click']();
out.empty = {};
[['grid-policies', 'bl-pol-empty'], ['grid-ids', 'bl-ids-empty'], ['grid-seen', 'bl-seen-empty']].forEach(([grid, id]) => {
    const options = R.grids[grid].options;
    const load = (phrase, response) => {
        options.requestHandler({searchPhrase: phrase});
        options.responseHandler(response);
        return byId(id).shown ? byId(id).getText() : null;
    };
    out.empty[grid] = [load('', {rows: []}), load('x', {rows: []}), load('', {rows: [{}]}), load('', {rows: []}),
                       load('', {status: 'failed'})];
});
/* the IPS drops grid's line: the setting off first; held when it is on; a status read while it shows
   gives it the setting's new state */
const ids = R.grids['grid-ids'].options;
const idsLoad = rows => { ids.requestHandler({searchPhrase: ''}); ids.responseHandler({rows: rows});
                          return byId('bl-ids-empty').shown ? byId('bl-ids-empty').getText() : null; };
const idsWith = on => { const s = copy(base); s.ids = {on: on}; R.status(s); };
out.idsEmpty = [];
idsWith(false); out.idsEmpty.push(idsLoad([]));
idsWith(true); out.idsEmpty.push(byId('bl-ids-empty').getText(), idsLoad([]), idsLoad([{}]));
idsWith(false); idsLoad([]); idsWith(true); out.idsEmpty.push(byId('bl-ids-empty').getText());
/* what the self-check holds: the IPS drops with their setting on, the block rules, the web categories */
const WHY = 'switched off by the self-check: something changed';
const idsLines = () => ({problem: line('bl-ids-problem'), rules: line('bl-ids-rules-off'), empty: idsLoad([])});
const heldWith = (ids, rules) => { const s = copy(base); s.ids = ids; s.rules = rules; R.status(s); return idsLines(); };
out.held = {
    idsOff: heldWith({on: false, wanted: true, problem: WHY}, ''),
    rulesOff: heldWith({on: true, wanted: true, problem: null, entries: 2}, WHY),
    rulesOffIdsNotOn: heldWith({on: false, wanted: false, problem: null}, WHY),
    notOn: heldWith({on: false, wanted: false, problem: WHY}, ''),
};
const card = i => byId('bl-cards').children[i].getText();
const catsWith = held => { const s = copy(base); s.categories.chosen = s.categories.applied = ['games'];
    s.categories.names = 34000; s.categories.memory = 27880000; s.categories.held_off = held;
    s.categories.message = held ? WHY : 'unchanged'; R.status(s);
    return {card: card(3), cls: byId('bl-cards').children[3].cls, total: line('bl-cat-total').text,
            last: line('bl-cat-line').text, dns: line('bl-pol-dns').text}; };
out.held.catsOn = catsWith(false);
out.held.catsOff = catsWith(true);
s = copy(base); s.categories.held_off = true; s.categories.message = WHY; R.status(s);
out.held.catsNone = {card: card(3), cls: byId('bl-cards').children[3].cls};
/* a request that failed: OPNsense's ajaxGet() hands over {}, its ajaxCall() the request itself */
out.failed = {status: [undefined, {}, {error: 'No answer could be read.'}].map(answer => {
    R.status(copy(base)); R.status(answer); return byId('bl-cards').children.map(c => c.getText()); }), apply: {}};
const request = {readyState: 4, status: 500, statusText: 'Internal Server Error', responseText: ''};
const undone = {status: 'failed', changes: ['blocklists_feodo: added'], errors: ['Filter reload did not finish. Error (1)']};
[['applyAct', 'bl-result'], ['applyCategoriesAct', 'bl-cat-result'], ['applyPoliciesAct', 'bl-pol-result']].forEach(([button, result]) => {
    out.failed.apply[button] = [request, undefined, {status: 'failed'}, undone, {status: 'ok', changes: []}].map(answer => {
        R.handlers[button + ':click'].call(byId(button));
        R.call(answer);
        return [byId(result).cls, byId(result).getText()]; });
});
console.log(JSON.stringify(out));
'''

FAILED = []
CHECKS = [0]


def check(ok, what):
    CHECKS[0] += 1
    if not ok:
        FAILED.append(what)
        print('FAIL ' + what)


def script():
    text = open(VOLT, encoding='utf-8').read()
    body = text.split('<script>', 1)[1].split('</script>', 1)[0]
    # a msgid inside the page's double-quoted strings, as Volt writes it there: its English, JS-escaped
    body = LANG.sub(lambda m: json.dumps(m.group(1).replace("\\'", "'"))[1:-1], body)
    body = re.sub(r'\{#.*?#\}', '', body, flags=re.S)
    if '{{' in body or '{%' in body:
        raise ValueError('a template expression is left in the script')
    return body


def texts():
    """What the Web policies tab and its switch's help tell the owner, read from the template and the form:
    the limits the lab and the review found, said where he sets the policies up."""
    volt = ' '.join(m.group(1) for m in LANG.finditer(open(VOLT, encoding='utf-8').read()))
    form = open(os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'controllers', 'OPNsense', 'BlockLists', 'forms',
                             'policies.xml'), encoding='utf-8').read()
    for where, text in (('tab', volt), ('switch\'s help', form)):
        # an address is held with whatever stands behind it: a router, a proxy, a DNS forwarder - Never map
        check('with all that reaches the firewall from it' in text and 'Never map of User Identity' in text
              and 'names for sure' not in text,
              'texts (%s): an address held with all behind it, and Never map named - not "for sure"' % where)
        # by DNS, only a client that asks Unbound itself: a domain member asking its domain controllers is not
        check('asks Unbound itself' in text and 'asks its domain controllers' in text,
              'texts (%s): by DNS, only a client asking Unbound itself - a domain member asking its domain controllers not' % where)
    check('Query Forwarding' in volt and '_msdcs' in volt, 'texts (tab): what to do - the members\' DNS at the firewall, '
          'the domain and its zones forwarded to the domain controllers')
    # privacy: what the TLS log the cut needs keeps, the lighter setting first; what the grid's count shows
    custom, extended = volt.find('sni in Eve TLS custom logging'), volt.find('Eve TLS extended logging, which writes')
    check(-1 < custom < extended and 'keeps the server names of every client' in volt and 'whether that user is logged on' in volt,
          'texts (tab): sni in custom logging said before extended logging, what either keeps, and what Addresses now shows')
    acl = open(os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'models', 'OPNsense', 'BlockLists', 'ACL', 'ACL.xml'),
               encoding='utf-8').read()
    check('how many addresses each policy holds now, so whether its users are logged on' in acl,
          'texts (privilege): the page shows how many addresses each policy holds now, so whether its users are logged on')


def layout():
    """The page's standard: each long explanation is a help block, hidden until full help is on, and every
    tab that has one also has a switch for it - its own, or its form's (base_form's, of the Web categories,
    the Web policies and Settings); the explanation that holds where os-xgs-npu is installed is one too."""
    volt = open(VOLT, encoding='utf-8').read()
    blocks = re.findall(r'<(?:div|span) ([^>]*data-for="help_for_[a-z]+"[^>]*)>', volt)
    check(blocks and all(re.search(r'class="hidden[ "]', b) for b in blocks),
          'layout: every help block hidden until full help is on: %r' % (blocks,))
    html = volt.split('</script>', 1)[1]
    tabs = re.split(r'\n    <div id="([a-z0-9]+)" class="tab-pane', html)
    for name, body in zip(tabs[1::2], tabs[2::2]):
        if 'data-for="help_for_' in body:
            check('id="show_all_help_' + name + '"' in body or 'base_form' in body,
                  'layout: the %s tab has a full help switch for its help' % name)
    switches = re.findall(r'id="(show_all_help_[a-z]+)"', html)
    check(switches == ['show_all_help_lists', 'show_all_help_categories', 'show_all_help_policies', 'show_all_help_ids'],
          'layout: the tabs\' own switches, one on each bar of a tab with help: %r' % (switches,))
    for name in ('categories', 'policies'):
        bar = html.split('<div id="%s" class="tab-pane' % name, 1)[1].split('<div class="bl-bar clearfix">', 1)[1]
        bar = bar.split('</div>', 1)[0]
        check('id="show_all_help_%s"' % name in bar, 'layout: the %s bar ends with its full help switch' % name)
    check('<span id="bl-project" style="display: none;"><span class="hidden" data-for="help_for_page">' in html,
          'layout: what os-xgs-npu changes, help shown only where it is installed')
    # the long texts that were always shown are help now: none left in a plain text-muted block
    for msgid in ('Each policy blocks its groups', 'Unbound DNS knows a client', 'Addresses now: those User Identity',
                  'Names: those of the copy fetched', 'Web categories block names by DNS', 'The sources of what the Intrusion'):
        at = html.index(msgid)
        check('data-for="help_for_' in html[html.rindex('<div', 0, at):at], 'layout: %s... is help' % msgid)


def main():
    node = shutil.which('node')
    if node is None:
        print('node is not installed: the page\'s script cannot be run here')
        return 1
    tmp = tempfile.mkdtemp(prefix='blocklists-page-')
    try:
        path = os.path.join(tmp, 'page.js')
        with open(path, 'w', encoding='utf-8') as fh:
            fh.write(HARNESS + script() + TESTS)
        run = subprocess.run([node, path], capture_output=True, text=True, encoding='utf-8', timeout=60)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if run.returncode != 0:
        print('FAIL the page\'s script under node:\n' + run.stderr[-3000:])
        return 1
    out = json.loads(run.stdout.strip().splitlines()[-1])
    typed = [name for name in sorted(os.listdir(FORMS)) if 'tokenize' in open(os.path.join(FORMS, name), encoding='utf-8').read()]
    check(typed == ['categories.xml', 'general.xml'] and out['tokenizers'] == 1,
          'the fields of a list typed in (%s): made ready once the forms are filled - %r' % (', '.join(typed), out['tokenizers']))
    on = out['on']
    check(on['held']['text'] == '5 addresses of their users, as User Identity maps them now',
          'Web policies: held now - %r' % (on['held'],))
    check(on['dns']['text'] == '5 addresses given to Unbound DNS, last changed 2026-11-19 10:00 UTC · 5 entries, under 1 MiB '
                               'in Unbound, an estimate', 'Web policies: by DNS - %r' % (on['dns'],))
    check(on['sni']['text'] == '5 addresses held by the policies now; 3 connections cut now, 3 in all', 'Web policies: by server name - %r' % (on['sni'],))
    check(not on['identity']['shown'] and not on['problem']['shown'] and not on['sniProblem']['shown'] and not on['dnsProblem']['shown'],
          'Web policies: nothing amiss - no warning shown')
    check(out['off'] == {'held': {'text': 'off', 'shown': True}, 'dns': {'text': 'off', 'shown': True}, 'sni': {'text': 'off', 'shown': True}},
          'Web policies: off - each line says so: %r' % (out['off'],))
    check(out['missing']['identity']['shown'] and not out['missing']['problem']['shown'],
          'Web policies: User Identity not installed - its warning, not the same reason twice: %r' % (out['missing'],))
    problems = out['problems']
    check(problems['problem'] == {'text': 'User Identity is off: no policy holds anyone', 'shown': True}
          and problems['sniProblem'] == {'text': 'the TLS log of the Intrusion Detection has no server name', 'shown': True}
          and 'the rebuild of the Unbound blocklist is owed to the next run' in problems['dns']['text']
          and problems['dns']['text'].endswith('Unbound DNS is off'),
          'Web policies: why no one is held, what the TLS log lacks, a rebuild owed, Unbound off - each said: %r' % (problems,))
    check('3 addresses not given to Unbound DNS, 2,048 for a category and a family at most: by server name alone' in out['over']['dns']['text']
          and 'not given to Unbound DNS' not in on['dns']['text'],
          'Web policies: addresses over the cap of Unbound\'s policies - said, with the cap; none over - nothing: %r' % (out['over'],))
    check(problems['dnsProblem'] == {'text': 'no Query Forwarding of Unbound DNS goes to the domain controllers of User Identity',
                                     'shown': True} and not out['problemsOff']['dnsProblem']['shown'],
          'Web policies: domain members most likely asking their domain controllers - said under By DNS while on, '
          'not while off: %r %r' % (problems['dnsProblem'], out['problemsOff']))
    check(not out['none']['identity']['shown'] and out['none']['held']['text'] == 'off',
          'Web policies: a status without them (an older status script) - drawn as off, no warning')
    grid = out['grid']
    check([grid[k] for k in ('search', 'get', 'set', 'add', 'del', 'toggle')] == [
        '/api/blocklists/settings/search_policy', '/api/blocklists/settings/get_policy/', '/api/blocklists/settings/set_policy/',
        '/api/blocklists/settings/add_policy/', '/api/blocklists/settings/del_policy/', '/api/blocklists/settings/toggle_policy/'],
        'grid: the policies\' endpoints: %r' % (grid,))
    check('Staff (a group, uid_staff)' in grid['wrap'] and 'aaa' not in grid['wrap'] and '>Staff<' in grid['wrapRaw']
          and '>-<' in grid['wrapEmpty'] and grid['number'] == '1,234' and grid['numberNone'] == '-',
          'grid: a list field by its labels, a plain one as it is, an empty one -, the counts: %r' % (grid,))
    cats = out['categories']
    check('for the web policies by user: 2 names, fetched x' in cats['policyState'] and 'fa-users' in cats['policyMark']
          and 'not chosen' in cats['notChosen'], 'Web categories: a category a policy alone names, marked and with its state: %r' % (cats,))
    check(out['forms'] == {'frm_general': '/api/blocklists/settings/get', 'frm_categories': '/api/blocklists/settings/get',
                           'frm_policies': '/api/blocklists/settings/get'}, 'the switch\'s form filled from the settings')
    lookup = out['lookup']
    items = next((x for x in lookup if isinstance(x, list)), [])
    check(items == ['Web category Gambling (gambling) - for the web policies by user, as a name under casino.example',
                    'Unbound DNS blocklist: the web policies by user, as a name under casino.example',
                    'Unbound DNS blocklist: a policy of Unbound DNS: Blocklists "Office"'],
          'Lookup: the category of a policy, the policies by user once (IPv4 and IPv6 alike), no address: %r' % (items,))
    check(out['apply']['requests'] == ['save frm_policies', 'call /api/blocklists/service/apply {}'] and out['apply']['result']['shown']
          and out['apply']['result']['text'].startswith('Saved. The policies reach Unbound DNS'),
          'Apply of the tab: its form saved, then the page\'s Apply, and said: %r' % (out['apply'],))
    empty = out['empty']
    off = 'Block what the IPS drops is off: turn it on in Settings.'
    held = 'No address held yet: one is held when the IPS policy drops what it sends.'
    check(out['idsEmpty'] == [off, held, held, None, held],
          'empty line of grid-ids: off first, held when on, a row, a status read while it shows: %r' % (out['idsEmpty'],))
    for grid, text in (('grid-policies', 'No web policy yet: add one with the + button, then Apply.'),
                       ('grid-ids', off),
                       ('grid-seen', 'No fingerprint seen: the end of the TLS log of the Intrusion Detection holds none.')):
        check(empty[grid] == [text, None, None, text, None],
              'empty line of %s: none, a search, a row, none again, a failed call - %r' % (grid, empty[grid]))
    why = 'switched off by the self-check: something changed'
    kept = out['held']
    check(kept['idsOff'] == {'problem': {'text': why, 'shown': True}, 'rules': {'text': 'Block rules: ', 'shown': False}, 'empty': held},
          'IPS drops: held off by the self-check, the setting on - why, and not "turn it on in Settings": %r' % (kept['idsOff'],))
    check(kept['rulesOff']['rules'] == {'text': 'Block rules: ' + why, 'shown': True} and not kept['rulesOff']['problem']['shown'],
          'IPS drops: the block rules held off - said where the addresses held are shown: %r' % (kept['rulesOff'],))
    check(not kept['rulesOffIdsNotOn']['rules']['shown'] and not kept['notOn']['problem']['shown'] and kept['notOn']['empty'] == off,
          'IPS drops: turned off in Settings - nothing of the self-check said: %r %r' % (kept['rulesOffIdsNotOn'], kept['notOn']))
    check('34,000 names in Unbound DNS' in kept['catsOn']['card'] and kept['catsOn']['total'].startswith('34,000 names at the most')
          and kept['catsOn']['dns'].startswith('5 addresses given to Unbound DNS'),
          'Web categories: applied - the card, the total and By DNS count them: %r' % (kept['catsOn'],))
    check('names in Unbound DNS' not in kept['catsOff']['card'] and 'off' in kept['catsOff']['card'] and 'warn' in kept['catsOff']['cls']
          and kept['catsOff']['total'] == '-' and kept['catsOff']['last'] == why and kept['catsOff']['dns'] == why,
          'Web categories: held off by the self-check - no name said to be in Unbound DNS: %r' % (kept['catsOff'],))
    check('0none chosen' in kept['catsNone']['card'] and 'warn' not in kept['catsNone']['cls'],
          'Web categories: held off with none chosen - the card as before: %r' % (kept['catsNone'],))
    failed = out['failed']
    check(failed['status'] == [['Block ListsStatus could not be read. ']] * 3,
          'a status that could not be read: one card that says so, no error in the script: %r' % (failed['status'],))
    none, red = 'The settings could not be applied.', 'alert alert-danger'
    for button, well, undone in (('applyAct', 'Nothing to change.', 'blocklists_feodo: added · Filter reload did not finish. Error (1)'),
                                 ('applyCategoriesAct', 'Saved. The web categories', 'Filter reload did not finish. Error (1)'),
                                 ('applyPoliciesAct', 'Saved. The policies', 'Filter reload did not finish. Error (1)')):
        said = failed['apply'][button]
        check(said[:3] == [[red, none]] * 3, '%s: a request that failed, no answer, nothing applied - said so, in red: %r' % (button, said[:3]))
        check(said[3] == [red, undone] and said[4][0] == 'text-muted' and said[4][1].startswith(well),
              '%s: a filter reload that did not load - what it said, in red; all well - as before: %r' % (button, said[3:]))
    texts()
    layout()
    print('%d of %d checks failed' % (len(FAILED), CHECKS[0]) if FAILED else '%d checks passed' % CHECKS[0])
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
