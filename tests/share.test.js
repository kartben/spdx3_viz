import assert from 'node:assert/strict';
import test from 'node:test';

import { buildShareHash, parseShareHash } from '../src/lib/share.js';

test('a share hash needs a sample to anchor to', () => {
  assert.equal(buildShareHash({ view: 'licenses' }), '');
  assert.equal(buildShareHash(null), '');
  assert.equal(parseShareHash(''), null);
  assert.equal(parseShareHash('#v=licenses'), null, 'no sample id is not a share link');
});

test('defaults are left out so the common link stays short', () => {
  assert.equal(buildShareHash({ sample: 'zephyr' }), 's=zephyr');
  assert.equal(buildShareHash({ sample: 'zephyr', view: 'dashboard' }), 's=zephyr');
  assert.equal(buildShareHash({ sample: 'zephyr', view: 'licenses' }), 's=zephyr&v=licenses');
  // Inventory is the Licenses view's default mode, so it adds nothing.
  assert.equal(
    buildShareHash({ sample: 'zephyr', view: 'licenses', licenseMode: 'inventory' }),
    's=zephyr&v=licenses'
  );
});

test('the compatibility settings survive a round trip', () => {
  const spot = {
    sample: 'zephyr',
    view: 'licenses',
    licenseMode: 'compatibility',
    compatPanel: 'matrix',
    compatOutbound: 'GPL-3.0-or-later',
    compatScope: 'zephyr:packages/zephyr-final',
    compatEdges: 'distributed'
  };
  const hash = buildShareHash(spot);
  assert.equal(
    hash,
    's=zephyr&v=licenses&lm=c&cp=m&co=GPL-3.0-or-later&cs=zephyr:packages/zephyr-final&ce=d'
  );

  const parsed = parseShareHash(`#${hash}`);
  assert.equal(parsed.sample, 'zephyr');
  assert.equal(parsed.view, 'licenses');
  assert.equal(parsed.licenseMode, 'compatibility');
  assert.equal(parsed.compatPanel, 'matrix');
  assert.equal(parsed.compatOutbound, 'GPL-3.0-or-later');
  assert.equal(parsed.compatScope, 'zephyr:packages/zephyr-final');
  assert.equal(parsed.compatEdges, 'distributed');
});

test('compatibility settings are dropped unless that tab is the one being shared', () => {
  const hash = buildShareHash({
    sample: 'zephyr',
    view: 'packages',
    licenseMode: 'inventory',
    compatOutbound: 'MIT',
    compatScope: 'pkg:a',
    compatEdges: 'distributed'
  });
  assert.equal(hash, 's=zephyr&v=packages');
});

test('a link with no compatibility settings parses to the defaults', () => {
  const parsed = parseShareHash('s=zephyr&v=licenses');
  assert.equal(parsed.licenseMode, 'inventory');
  assert.equal(parsed.compatPanel, 'check');
  assert.equal(parsed.compatOutbound, null);
  assert.equal(parsed.compatScope, null);
  assert.equal(parsed.compatEdges, 'all');
});

test('the older link fields still round trip', () => {
  const hash = buildShareHash({
    sample: 'linux',
    view: 'graph',
    expanded: 'pkg:a',
    detail: 'pkg:b',
    graphSelected: 'pkg:c'
  });
  const parsed = parseShareHash(hash);
  assert.equal(parsed.expanded, 'pkg:a');
  assert.equal(parsed.detail, 'pkg:b');
  assert.equal(parsed.graphSelected, 'pkg:c');
});

test('Functional Safety kind and layout survive a round trip', () => {
  const hash = buildShareHash({
    sample: 'functional-safety',
    view: 'requirements',
    expanded: 'ver:brake-test',
    requirementKind: 'functionalsafety_RequirementVerification',
    requirementLayout: 'list'
  });
  assert.equal(hash, 's=functional-safety&v=requirements&e=ver:brake-test&rk=ver&rl=l');
  const parsed = parseShareHash(`#${hash}`);
  assert.equal(parsed.requirementKind, 'functionalsafety_RequirementVerification');
  assert.equal(parsed.requirementLayout, 'list');
  assert.equal(parsed.expanded, 'ver:brake-test');
});

test('the Requirements chip and an unpinned layout stay out of the hash', () => {
  const hash = buildShareHash({
    sample: 'functional-safety',
    view: 'requirements',
    requirementKind: 'Requirement'
  });
  assert.equal(hash, 's=functional-safety&v=requirements');
  const parsed = parseShareHash(hash);
  assert.equal(parsed.requirementKind, 'Requirement');
  assert.equal(parsed.requirementLayout, null);
});

test('All / tree / evaluations encode as short codes', () => {
  const all = parseShareHash(
    buildShareHash({
      sample: 'functional-safety',
      view: 'requirements',
      requirementKind: '',
      requirementLayout: 'tree'
    })
  );
  assert.equal(all.requirementKind, '');
  assert.equal(all.requirementLayout, 'tree');

  const evals = parseShareHash(
    buildShareHash({
      sample: 'functional-safety',
      view: 'requirements',
      requirementKind: 'functionalsafety_EvaluationResult'
    })
  );
  assert.equal(evals.requirementKind, 'functionalsafety_EvaluationResult');
});

test('Supply Chain angles survive a round trip and timeline stays omitted', () => {
  const map = buildShareHash({
    sample: 'paper-plane',
    view: 'supplychain',
    supplyChainMode: 'map'
  });
  assert.equal(map, 's=paper-plane&v=supplychain&svm=mp');
  assert.equal(parseShareHash(map).supplyChainMode, 'map');

  const timeline = buildShareHash({
    sample: 'paper-plane',
    view: 'supplychain',
    supplyChainMode: 'timeline'
  });
  assert.equal(timeline, 's=paper-plane&v=supplychain');
  assert.equal(parseShareHash(timeline).supplyChainMode, null);
});

test('a percent-encoded older link still parses', () => {
  const parsed = parseShareHash('s=zephyr&v=licenses&lm=c&cs=zephyr%3Apackages%2Fzephyr-final');
  assert.equal(parsed.compatScope, 'zephyr:packages/zephyr-final');
});

test('an HTTPS SPDX id keeps its colon and slash readable, and encodes #', () => {
  const id = 'https://spdx.org/spdxdocs/helios-aeb-4.7.2#verification/sg-01';
  const hash = buildShareHash({
    sample: 'functional-safety',
    view: 'requirements',
    expanded: id
  });
  assert.equal(
    hash,
    's=functional-safety&v=requirements&e=https://spdx.org/spdxdocs/helios-aeb-4.7.2%23verification/sg-01'
  );
  assert.equal(parseShareHash(hash).expanded, id);
  // Some browsers decode %23 in location.hash. '#' is not a query delimiter,
  // so the SPDX id must still come back whole.
  assert.equal(
    parseShareHash(
      '#s=functional-safety&v=requirements&e=https://spdx.org/spdxdocs/helios-aeb-4.7.2#verification/sg-01'
    ).expanded,
    id
  );
});

test('older Functional Safety and Supply Chain links still parse', () => {
  const fs = parseShareHash('s=functional-safety&v=requirements&e=req:sg-01');
  assert.equal(fs.requirementKind, 'Requirement');
  assert.equal(fs.requirementLayout, null);
  assert.equal(fs.expanded, 'req:sg-01');

  const sc = parseShareHash('s=paper-plane&v=supplychain&e=act:fold');
  assert.equal(sc.supplyChainMode, null);
  assert.equal(sc.expanded, 'act:fold');
});

test('Coverage matrix kind survives a round trip and verification stays omitted', () => {
  const impl = buildShareHash({
    sample: 'functional-safety',
    view: 'requirements',
    safetyViewMode: 'coverage',
    coverageKind: 'implementation'
  });
  assert.equal(impl, 's=functional-safety&v=requirements&fsm=c&cm=i');
  const parsedImpl = parseShareHash(impl);
  assert.equal(parsedImpl.view, 'requirements');
  assert.equal(parsedImpl.safetyViewMode, 'coverage');
  assert.equal(parsedImpl.coverageKind, 'implementation');

  const def = buildShareHash({
    sample: 'functional-safety',
    view: 'requirements',
    safetyViewMode: 'coverage',
    coverageKind: 'verification'
  });
  assert.equal(def, 's=functional-safety&v=requirements&fsm=c');
  const parsedDef = parseShareHash(def);
  assert.equal(parsedDef.safetyViewMode, 'coverage');
  assert.equal(parsedDef.coverageKind, 'verification');
});

test('older v=coverage links land on the Functional Safety coverage panel', () => {
  const legacy = parseShareHash('s=functional-safety&v=coverage&cm=i');
  assert.equal(legacy.view, 'requirements');
  assert.equal(legacy.safetyViewMode, 'coverage');
  assert.equal(legacy.coverageKind, 'implementation');
});

test('a query travels with the views that answer it, and no others', () => {
  const query = 'type:package severity>=high ->dependsOn+(name:"a b") c&d=#1 100%';
  for (const view of ['query', 'graph']) {
    const hash = buildShareHash({ sample: 'zephyr', view, query });
    assert.equal(parseShareHash(`#${hash}`).query, query);
  }
  assert.equal(
    buildShareHash({ sample: 'zephyr', view: 'packages', query }),
    's=zephyr&v=packages'
  );
  assert.equal(parseShareHash('#s=zephyr&v=query').query, '');
});
