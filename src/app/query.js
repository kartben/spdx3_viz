/* Querying: runs the query language of lib/query.js against the loaded document,
   for the Query view and for every other search box. A box holding plain text
   keeps its own matching; one holding a query gets the ids it matches. */

import {
  completeQuery,
  describeQuery,
  entryTypeKey,
  evidenceLabels,
  fieldLabels,
  isMeaningfulValue,
  isStructuredQuery,
  licenseIndividualToken,
  narrowQuery,
  parseQuery,
  QUERY_RECIPES,
  QUERY_SYNTAX,
  QUERY_TYPES,
  queryEvidence,
  quoteQueryValue,
  resolveQueryField,
  runQuery,
  toCsv
} from '../lib/index.js';
import { VEX_FILTER_KEYS } from './loading.js';

// Everything derived from the document, built on first use and dropped with the
// search corpus (a fresh parse, or a scan adding findings). Kept off the
// reactive state, which would proxy every element it touches.
let context = null;
let schema = null;
let evaluated = new Map(); // query text -> result
let plainTexts = new Map(); // search text -> whether it is a query
let recipeRun = 0;

const CACHE_CAP = 32;

function remember(cache, key, value) {
  if (cache.size >= CACHE_CAP) cache.delete(cache.keys().next().value);
  cache.set(key, value);
  return value;
}

const push = (map, key, value) => {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
};

const idsOf = (to) => (Array.isArray(to) ? to : [to]);

/** Counts how often each value occurs, most frequent first. */
function countValues(lists) {
  const counts = new Map();
  for (const values of lists) {
    for (const v of new Set(values)) counts.set(v, (counts.get(v) || 0) + 1);
  }
  return [...counts]
    .map(([value, count]) => ({ value, count }))
    .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value));
}

// Properties that structure the document rather than describe an element.
const STRUCTURAL_PROPERTIES = new Set(['type', 'spdxId', '@id', 'creationInfo']);

export const queryMixin = {
  querySyntax: QUERY_SYNTAX,

  _resetQueryMemos() {
    context = null;
    schema = null;
    evaluated = new Map();
    plainTexts = new Map();
    recipeRun++;
    this.queryRecipeCounts = {};
  },

  // What the evaluator reads the document through (QueryContext in
  // lib/query-fields.js).
  _queryContext() {
    if (context) return context;

    // Grouped by kind the way the corpus is, then by name within each.
    const kinds = new Map();
    const byId = new Map();
    for (const c of this.searchCorpus) {
      if (byId.has(c.id)) continue;
      const el = this.elementMap.get(c.id) || this.virtualVulnMap?.get(c.id) || null;
      const { id, nodeType, name, typeLabel, sub, virtual } = c;
      const entry = { id, el, nodeType, name, typeLabel, sub, virtual, _n: c._n };
      byId.set(c.id, entry);
      push(kinds, c.nodeType, entry);
    }
    const byName = (a, b) => (a._n < b._n ? -1 : a._n > b._n ? 1 : 0);
    const entries = [...kinds.values()].flatMap((list) => list.sort(byName));

    const licenses = new Map();
    for (const lic of this.licenses) {
      const label = licenseIndividualToken(lic.id) || lic.label || lic.id;
      for (const id of new Set([...(lic.declaredBy || []), ...(lic.concludedBy || [])])) {
        push(licenses, id, label);
      }
    }

    // The parser keeps VEX statements apart from the other relationships.
    const vexFrom = new Map();
    const vexTo = new Map();
    for (const rel of this.vexRelationships || []) {
      push(vexFrom, rel.from, rel);
      for (const id of idsOf(rel.to)) push(vexTo, id, rel);
    }
    const joined = (index, extra) => (id) => {
      const a = index.get(id);
      const b = extra.get(id);
      return a && b ? [...a, ...b] : a || b || [];
    };

    const vulns = this._queryVulnLinks();
    context = {
      entries,
      byId,
      relFrom: joined(this.relFromIndex, vexFrom),
      relTo: joined(this.relToIndex, vexTo),
      usesOf: (id) => this.impactChildIndex.get(id) || [],
      usersOf: (id) => this.impactParentIndex.get(id) || [],
      licensesOf: (id) => licenses.get(id) || [],
      suppliersOf: (el) =>
        [...this.packageSuppliers(el), ...this.packageOriginators(el)].map((a) => a.displayName),
      vulnsOf: (id) => vulns.get(id) || [],
      safetyStatusOf: (el) => this.requirementSafetyStatus(el)?.key || '',
      isRoot: (id) => this.impactRoots.has(id)
    };
    return context;
  },

  // Element id -> the vulnerabilities linked to it, each with its status there.
  // A VEX statement is a verdict; a scan match or a bare link only says the
  // question exists, so it never overrides one.
  _queryVulnLinks() {
    const links = new Map();
    for (const vuln of this.allVulnerabilities) {
      links.set(vuln.spdxId, [{ vuln, status: vuln.overallStatus || 'unknown' }]);
      const judged = new Set();
      for (const a of vuln.assessments || []) {
        judged.add(a.packageId);
        push(links, a.packageId, { vuln, status: a.status });
      }
      const matched = (vuln.online?.matched || []).map((m) => m.spdxId);
      for (const id of new Set([...matched, ...this._vulnSubjects(vuln.spdxId)])) {
        if (!judged.has(id)) push(links, id, { vuln, status: 'unknown' });
      }
    }
    return links;
  },

  // What the parser and the completions can say about this document. Each part
  // is a scan, so none of them runs before something asks for it.
  _querySchema() {
    if (schema) return schema;
    let properties = null;
    let relTypes = null;
    let types = null;
    const values = new Map();
    const readProperties = () => {
      const found = new Map();
      for (const e of this._queryContext().entries) {
        for (const name in e.el) {
          if (STRUCTURAL_PROPERTIES.has(name)) continue;
          const prop = found.get(name);
          if (prop) prop.nodeTypes.add(e.nodeType);
          else found.set(name, { name, nodeTypes: new Set([e.nodeType]) });
        }
      }
      const byWord = new Map();
      for (const p of found.values()) {
        byWord.set(p.name.toLowerCase().replace(/^[a-z]+_/, ''), p);
      }
      for (const p of found.values()) byWord.set(p.name.toLowerCase(), p);
      return byWord;
    };
    schema = {
      property: (word) => (properties ??= readProperties()).get(word) || null,
      relTypes: () =>
        (relTypes ??= countValues(
          [...this.relationships, ...(this.vexRelationships || [])].map((r) =>
            r.relationshipType ? [r.relationshipType] : []
          )
        )),
      types: () =>
        (types ??= countValues(this._queryContext().entries.map((e) => [entryTypeKey(e)]))),
      values: (field) => {
        if (!values.has(field.key)) {
          const ctx = this._queryContext();
          values.set(field.key, countValues(ctx.entries.map((e) => fieldLabels(field, e, ctx))));
        }
        return values.get(field.key);
      }
    };
    return schema;
  },

  // Runs a query, or says what is wrong with it. `ids` is null on an error.
  evaluateQuery(text) {
    // Read before the cache so whatever is rendering follows a new document or a
    // finished scan, which are what the caches are dropped for.
    void this.elementMap;
    void this.onlineSync.ranAt;
    const key = (text || '').trim();
    const known = evaluated.get(key);
    if (known) return known;
    const { ast, error } = parseQuery(key, this._querySchema());
    const entries = ast ? runQuery(ast, this._queryContext()) : [];
    return remember(evaluated, key, {
      ast,
      error,
      entries,
      ids: ast ? new Set(entries.map((e) => e.id)) : null,
      description: describeQuery(ast)
    });
  },

  // The result when a search box holds a query, or null for plain text.
  searchAsQuery(text) {
    const key = (text || '').trim();
    if (!key) return null;
    let structured = plainTexts.get(key);
    if (structured === undefined) {
      structured = remember(plainTexts, key, isStructuredQuery(key, this._querySchema()));
    }
    return structured ? this.evaluateQuery(key) : null;
  },

  // Applies a query's error fix to whichever search box holds it.
  fixSearch(field) {
    const { error } = this.evaluateQuery(this[field]);
    // The error's position is relative to the trimmed text.
    const text = (this[field] || '').trim();
    if (error?.fix == null) return;
    this[field] = text.slice(0, error.start) + error.fix + text.slice(error.end);
    if (field === 'queryDraft') this.commitQuery();
    else if (field === 'graphSearchQuery') this.graphSearch();
    else this.restreamView(this.currentView);
  },

  // ---- The Query view ----

  get queryResults() {
    return this.evaluateQuery(this.queryText).entries;
  },

  // Kinds of element among the results, to narrow them by one more term.
  get queryFacets() {
    const result = this.evaluateQuery(this.queryText);
    result.facets ??= countValues(result.entries.map((e) => [entryTypeKey(e)])).map((f) => ({
      ...f,
      label: QUERY_TYPES[f.value]?.[f.count === 1 ? 'label' : 'plural'] || f.value,
      color: this.nodeTypeColor(result.entries.find((e) => entryTypeKey(e) === f.value).nodeType)
    }));
    return result.facets;
  },

  // What the query asked about, for one result: the severity that made it match,
  // the license it was picked for.
  queryEntryEvidence(entry) {
    const result = this.evaluateQuery(this.queryText);
    // The name is what the row already shows.
    result.evidence ??= queryEvidence(result.ast).filter((x) => x.field.key !== 'name');
    const ctx = this._queryContext();
    return result.evidence
      .map((x) => ({ key: x.field.key, values: evidenceLabels(x, entry, ctx) }))
      .filter((x) => x.values.length)
      .map(({ key, values }) => ({
        key,
        text:
          values.slice(0, 3).join(', ') +
          (values.length > 3 ? ` and ${values.length - 3} more` : '')
      }));
  },

  // Takes over what was typed. A query that does not parse yet leaves the last
  // good results up rather than blanking the view between two keystrokes, and
  // so does half a field name, which until it is finished is a word to look up.
  commitQuery(typing = false) {
    const { error, entries } = this.evaluateQuery(this.queryDraft);
    if (error) return;
    if (typing && !entries.length && this.querySuggestions.items.length) return;
    const text = this.queryDraft.trim();
    if (text === this.queryText) return;
    this.queryText = text;
    this.restreamView('query');
    this._syncNavEntry();
  },

  setQuery(text) {
    this.queryDraft = text;
    this.queryText = text.trim();
    this.closeQuerySuggestions();
    this.restreamView('query');
    this._scheduleNavPush();
  },

  // Opens the Query view on a query, or on plain text from another search box.
  openQuery(text) {
    const raw = (text || '').trim();
    const plain = raw && !this.searchAsQuery(raw) && !/^[\w.@/+][\w.@/+-]*$/.test(raw);
    this.setQuery(plain ? `"${raw.replace(/"/g, '')}"` : raw);
    this.switchView('query');
  },

  narrowQueryTo(type) {
    this.setQuery(narrowQuery(this.queryText, `type:${type}`, this._querySchema()));
  },

  openQueryEntry(entry) {
    if (entry.nodeType === 'license') this.navigateToLicense(entry.id);
    else this.navigateTo(entry.id);
  },

  // Puts the results in context: the graph searches with the same query, and any
  // kind of node among them that was switched off comes back on.
  showQueryInGraph(text = this.queryText) {
    const types = new Set(this.evaluateQuery(text).entries.map((e) => e.nodeType));
    this.graphFilters.forEach((f) => {
      if (types.has(f.key)) f.active = true;
      if (types.has('vulnerability') && VEX_FILTER_KEYS.has(f.key)) f.active = true;
    });
    this.graphSearchQuery = text;
    this.graphSearchMode = 'focus';
    this.graphSelectedNodeId = null;
    this.graphNavTrail = [];
    this.switchView('graph');
  },

  exportQueryCsv() {
    const { ast, entries } = this.evaluateQuery(this.queryText);
    const ctx = this._queryContext();
    const base = ['version', 'supplier', 'license', 'purl'].map((k) => resolveQueryField(k));
    const extra = queryEvidence(ast)
      .map((x) => x.field)
      .filter((f) => f.key !== 'name' && f.key !== 'id' && !base.includes(f));
    const fields = [...base, ...extra];
    const rows = entries.map((e) => [
      e.typeLabel,
      e.name,
      ...fields.map((f) => fieldLabels(f, e, ctx).join('; ')),
      e.id
    ]);
    const csv = toCsv([['type', 'name', ...fields.map((f) => f.key), 'spdxId'], ...rows]);
    // The byte order mark is what makes Excel read the file as UTF-8.
    const url = URL.createObjectURL(new Blob(['\ufeff', csv], { type: 'text/csv;charset=utf-8' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `${this.loadedSampleId || 'sbom'}-query.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },

  // Ready-made queries that make sense for this document, kept in the order of
  // their groups.
  _queryRecipes() {
    void this.elementMap;
    void this.onlineSync.ranAt;
    const present = new Set(
      this._querySchema()
        .types()
        .map((t) => t.value)
    );
    const recipes = QUERY_RECIPES.filter((r) => r.needs.some((t) => present.has(t)));
    const hub = this._mostUsedPackage();
    if (hub) {
      recipes.push({
        group: 'Structure',
        title: `Everything that relies on ${hub}`,
        query: `uses:(type:package name=${quoteQueryValue(hub)})`
      });
    }
    const groups = new Map();
    for (const r of recipes) push(groups, r.group, r);
    return [...groups.values()].flat();
  },

  // Those that find something, by group. One still being counted is left out, so
  // the list only ever grows at its end.
  get queryRecipeGroups() {
    const groups = new Map();
    for (const r of this._queryRecipes()) {
      if (this.queryRecipeCounts[r.query]) push(groups, r.group, r);
    }
    return [...groups].map(([name, items]) => ({ name, items }));
  },

  get noQueryRecipeMatches() {
    return this._queryRecipes().every((r) => this.queryRecipeCounts[r.query] === 0);
  },

  _mostUsedPackage() {
    let best = null;
    let most = 1; // one user is nothing to ask about
    for (const e of this._queryContext().entries) {
      if (e.nodeType !== 'package') continue;
      const users = this.impactParentIndex.get(e.id)?.length || 0;
      if (users > most) {
        most = users;
        best = e;
      }
    }
    return best && isMeaningfulValue(best.el?.name) ? best.el.name : '';
  },

  // Counts the ready-made queries one at a time, so opening the view on a large
  // SBOM never waits for all of them.
  countQueryRecipes() {
    const run = ++recipeRun;
    const queue = this._queryRecipes().map((r) => r.query);
    const next = () => {
      if (run !== recipeRun || !queue.length) return;
      const query = queue.shift();
      this.queryRecipeCounts[query] = this.evaluateQuery(query).entries.length;
      setTimeout(next);
    };
    setTimeout(next);
  },

  // ---- Completion ----

  updateQuerySuggestions() {
    const input = this.$refs.queryInput;
    const caret = input?.selectionStart ?? this.queryDraft.length;
    const { from, to, items } = completeQuery(this.queryDraft, caret, this._querySchema());
    this.querySuggestions = { from, to, items };
    this.querySuggestIndex = -1;
  },

  closeQuerySuggestions() {
    this.querySuggestions = { from: 0, to: 0, items: [] };
    this.querySuggestIndex = -1;
  },

  acceptQuerySuggestion(item) {
    const { from, to } = this.querySuggestions;
    this.queryDraft = this.queryDraft.slice(0, from) + item.insert + this.queryDraft.slice(to);
    const caret = from + item.insert.length;
    this.closeQuerySuggestions();
    this.commitQuery();
    this.$nextTick(() => {
      const input = this.$refs.queryInput;
      input?.focus();
      input?.setSelectionRange(caret, caret);
      // A field name is only half a term: go straight on to its values.
      if (item.insert.endsWith(':')) this.updateQuerySuggestions();
    });
  },

  queryKeydown(event) {
    const { items } = this.querySuggestions;
    const active = items[this.querySuggestIndex];
    if ((event.key === 'ArrowDown' || event.key === 'ArrowUp') && items.length) {
      event.preventDefault();
      const step = event.key === 'ArrowDown' ? 1 : -1;
      const from = this.querySuggestIndex < 0 && step < 0 ? 0 : this.querySuggestIndex;
      this.querySuggestIndex = (from + step + items.length) % items.length;
    } else if (event.key === 'Tab' && !event.shiftKey && items.length) {
      event.preventDefault();
      this.acceptQuerySuggestion(active || items[0]);
    } else if (event.key === 'Enter') {
      event.preventDefault();
      if (active) this.acceptQuerySuggestion(active);
      else {
        this.closeQuerySuggestions();
        this.commitQuery();
      }
    } else if (event.key === 'Escape' && items.length) {
      event.stopPropagation();
      this.closeQuerySuggestions();
      this.commitQuery();
    }
  },

  // ---- Address bar ----

  // The query is part of the spot wherever the whole screen answers it.
  _queryNavState() {
    const query =
      this.currentView === 'query'
        ? this.queryText
        : this.currentView === 'graph'
          ? this.graphSearchQuery.trim()
          : '';
    return query ? { query } : {};
  },

  _applyQueryNavState(state) {
    if (state.view === 'query') {
      this.queryDraft = this.queryText = state.query || '';
      this.closeQuerySuggestions();
    } else if (state.view === 'graph') {
      this.graphSearchQuery = state.query || '';
      if (this.currentView === 'graph') this.graphSearch();
    }
  }
};
