import assert from 'node:assert/strict';
import test from 'node:test';

import { derivedMixin } from '../src/app/derived.js';
import { queryMixin } from '../src/app/query.js';
import { toCsv } from '../src/lib/csv.js';
import { QUERY_RECIPES, QUERY_SYNTAX } from '../src/lib/query-recipes.js';
import { parseQuery } from '../src/lib/query.js';

// How the app wires the query language into its search boxes, its Query view
// and its address bar. The language itself is covered by query.test.js.

const AGENTS = [
  { spdxId: 'a:acme', type: 'Organization', name: 'Acme (EU)' },
  { spdxId: 'a:zoe', type: 'Person', name: 'Zoe' }
];

function makeApp(overrides = {}) {
  const app = {};
  for (const mixin of [derivedMixin, queryMixin]) {
    Object.defineProperties(app, Object.getOwnPropertyDescriptors(mixin));
  }
  Object.assign(app, {
    agents: AGENTS,
    agentSearch: '',
    agentSort: 'name',
    agentEmail: () => '',
    cleanName: (id) => id,
    elementMap: new Map(AGENTS.map((a) => [a.spdxId, a])),
    searchCorpus: AGENTS.map((a) => ({
      id: a.spdxId,
      nodeType: 'agent',
      name: a.name,
      typeLabel: a.type,
      sub: '',
      _n: a.name.toLowerCase(),
      _s: '',
      _id: a.spdxId
    })),
    licenses: [],
    relationships: [],
    vexRelationships: [],
    relFromIndex: new Map(),
    relToIndex: new Map(),
    impactChildIndex: new Map(),
    impactParentIndex: new Map(),
    impactRoots: new Set(),
    vulnerabilities: [],
    onlineVulns: [],
    onlineSync: { ranAt: 0 },
    packageSuppliers: () => [],
    packageOriginators: () => [],
    requirementSafetyStatus: () => null,
    currentView: 'agents',
    queryDraft: '',
    queryText: '',
    querySuggestions: { from: 0, to: 0, items: [] },
    graphSearchQuery: '',
    navSyncs: 0,
    restreamView() {},
    graphSearch() {},
    _syncNavEntry() {
      this.navSyncs++;
    },
    _scheduleNavPush() {},
    ...overrides
  });
  app._resetQueryMemos();
  return app;
}

const names = (list) => list.map((x) => x.name);

test('a list box takes plain text as before, or a query', () => {
  const app = makeApp();
  const search = (text) => {
    app.agentSearch = text;
    return names(app.filteredAgents);
  };
  assert.deepEqual(search(''), ['Acme (EU)', 'Zoe']);
  assert.deepEqual(search('acme (eu)'), ['Acme (EU)']);
  assert.deepEqual(search('nothing like it'), []);
  assert.deepEqual(search('name:z*'), ['Zoe']);
  assert.deepEqual(search('-name:z*'), ['Acme (EU)']);
});

test('a query with an error narrows nothing, and its fix can be applied', () => {
  const app = makeApp();
  app.agentSearch = 'name:zoe mising:version';
  assert.equal(app.filteredAgents.length, 2);
  assert.equal(app.searchAsQuery(app.agentSearch).error.fix, 'missing');
  app.fixSearch('agentSearch');
  assert.equal(app.agentSearch, 'name:zoe missing:version');
  assert.equal(app.searchAsQuery(app.agentSearch).error, null);
});

test('results follow a new document once the memos are dropped', () => {
  const app = makeApp();
  assert.equal(app.evaluateQuery('name:zoe').entries.length, 1);
  assert.equal(app.evaluateQuery('name:zoe'), app.evaluateQuery(' name:zoe '));
  app.searchCorpus = app.searchCorpus.slice(0, 1);
  app._resetQueryMemos();
  assert.equal(app.evaluateQuery('name:zoe').entries.length, 0);
});

test('the view keeps its last results until the typed query is ready', () => {
  const app = makeApp({ currentView: 'query' });
  const type = (text, suggestions = []) => {
    app.queryDraft = text;
    app.querySuggestions = { from: 0, to: 0, items: suggestions };
    app.commitQuery(true);
    return app.queryText;
  };
  assert.equal(type('name:zoe'), 'name:zoe');
  assert.equal(type('name:zoe ver', [{ insert: 'version:' }]), 'name:zoe');
  assert.equal(type('name:zoe version:'), 'name:zoe');
  assert.equal(type('name:zoe nothing'), 'name:zoe nothing');
  assert.equal(type(''), '');
  assert.equal(app.navSyncs, 3);
});

test('the query travels in the address bar of the views it covers', () => {
  const app = makeApp({ currentView: 'query', queryText: 'name:zoe', graphSearchQuery: ' lib ' });
  assert.deepEqual(app._queryNavState(), { query: 'name:zoe' });
  app.currentView = 'graph';
  assert.deepEqual(app._queryNavState(), { query: 'lib' });
  app.currentView = 'agents';
  assert.deepEqual(app._queryNavState(), {});

  app._applyQueryNavState({ view: 'query', query: 'type:agent' });
  assert.deepEqual([app.queryDraft, app.queryText], ['type:agent', 'type:agent']);
  app._applyQueryNavState({ view: 'graph' });
  assert.equal(app.graphSearchQuery, '');
});

test('text from another search box opens as the same search', () => {
  const app = makeApp({ switchView() {} });
  const open = (text) => {
    app.openQuery(text);
    return [app.queryText, names(app.queryResults)];
  };
  assert.deepEqual(open('zoe'), ['zoe', ['Zoe']]);
  assert.deepEqual(open('Acme (EU)'), ['"Acme (EU)"', ['Acme (EU)']]);
  assert.deepEqual(open('name:zoe'), ['name:zoe', ['Zoe']]);
});

test('ready-made queries that find nothing are left out', async () => {
  const pkg = (spdxId, name, version) => ({
    spdxId,
    type: 'software_Package',
    name,
    software_packageVersion: version
  });
  const count = async (packages) => {
    const app = makeApp({
      elementMap: new Map(packages.map((p) => [p.spdxId, p])),
      searchCorpus: packages.map((p) => ({
        id: p.spdxId,
        nodeType: 'package',
        name: p.name,
        typeLabel: 'Package',
        sub: '',
        _n: p.name
      }))
    });
    app.packageSuppliers = () => [{ displayName: 'Acme' }];
    assert.deepEqual(app.queryRecipeGroups, []);
    app.countQueryRecipes();
    const total = app._queryRecipes().length;
    while (Object.keys(app.queryRecipeCounts).length < total) {
      await new Promise((done) => setTimeout(done));
    }
    return app;
  };

  const some = await count([pkg('p:1', 'one', '1.0'), pkg('p:2', 'two')]);
  const titles = some.queryRecipeGroups.flatMap((g) => g.items.map((r) => r.title));
  assert.ok(titles.includes('Packages with no version'));
  assert.ok(!titles.includes('Packages with no supplier'));
  assert.ok(some.queryRecipeGroups.every((g) => g.items.length));
  assert.equal(some.noQueryRecipeMatches, false);

  const none = makeApp();
  none._queryRecipes = () => [{ group: 'Gaps', title: '', query: 'name:nothing' }];
  assert.equal(none.noQueryRecipeMatches, false, 'not before it has been counted');
  none.queryRecipeCounts = { 'name:nothing': 0 };
  assert.equal(none.noQueryRecipeMatches, true);
  assert.deepEqual(none.queryRecipeGroups, []);
});

test('every ready-made query and syntax example parses', () => {
  const examples = QUERY_SYNTAX.map((s) => s.code).filter((code) => !code.includes(', '));
  for (const text of [...QUERY_RECIPES.map((r) => r.query), ...examples]) {
    const relTypes = () => [{ value: 'dependsOn', count: 1 }];
    const schema = { property: () => null, relTypes, types: () => [], values: () => [] };
    assert.equal(parseQuery(text, schema).error, null, text);
  }
});

test('CSV quotes what needs it and never exports a formula', () => {
  assert.equal(toCsv([['a,b', 'say "hi"', 'x\ny', null, 3]]), '"a,b","say ""hi""","x\ny",,3');
  assert.equal(toCsv([['=1+1', '+1', '-1', '@SUM(A1)']]), "'=1+1,'+1,'-1,'@SUM(A1)");
  assert.equal(toCsv([['@scope/pkg']]), '@scope/pkg');
});
