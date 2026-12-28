import { createState } from './app/state.js';
import { loadingMixin } from './app/loading.js';
import { addFilesMixin } from './app/add-files.js';
import { derivedMixin } from './app/derived.js';
import { accessorsMixin } from './app/accessors.js';
import { navigationMixin } from './app/navigation.js';
import { detailPanelMixin } from './app/detail-panel.js';
import { searchMixin } from './app/search.js';
import { paletteMixin } from './app/palette.js';
import { queryMixin } from './app/query.js';
import { securityMixin } from './app/security.js';
import { licensesMixin } from './app/licenses.js';
import { compatibilityMixin } from './app/compatibility.js';
import { scopeMixin } from './app/scope.js';
import { supplyChainMixin } from './app/supply-chain.js';
import { coverageMixin } from './app/coverage.js';
import { graphMixin } from './app/graph.js';
import { rawMixin } from './app/raw.js';
import { changelogMixin } from './app/changelog.js';
import { statisticsMixin } from './app/statistics.js';
import { impactMixin } from './app/impact.js';

/* The spdxApp Alpine component: assembles fresh state with behaviour mixins. */

// Lifecycle wiring, kept here since it reaches across several concerns.
const lifecycleMixin = {
  init() {
    this.$watch('currentView', (v) => {
      if (v === 'graph') this.$nextTick(() => this.renderGraph());
      if (v === 'statistics') this.$nextTick(() => this.renderStatisticsCharts());
      // Learn the bundled index's build date the first time Security is shown,
      // for the NVD-source hint. Watching currentView (rather than switchView)
      // covers every entry path, including opening straight into Security via a
      // deep link. No-op if already fetched or the index isn't hosted.
      if (v === 'security') this.ensureNvdBundleMeta();
      if (v === 'supplychain' && this.supplyChainViewMode === 'states') {
        this.renderSupplyChainStateDiagram();
      }
      if (v === 'requirements' && this.safetyViewMode === 'coverage') {
        this.$nextTick(() => this.bindCoverageScroll());
      }
    });
    this.$watch('safetyViewMode', (mode) => {
      if (mode === 'coverage') this.$nextTick(() => this.bindCoverageScroll());
    });
    // The Supply Chain state machine is drawn with Mermaid, which is imported
    // lazily; (re)render it whenever the States angle becomes visible. The
    // render method retries until its host element is in the DOM.
    this.$watch('supplyChainViewMode', (mode) => {
      if (mode === 'states') this.renderSupplyChainStateDiagram();
    });
    this.$watch('dataLoaded', (loaded) => {
      if (loaded) this._initNavHistory();
    });
    // A null history state is the pre-load landing entry: navigating back to it
    // (browser Back / "previous") returns to the home screen rather than leaving
    // the loaded document stuck on screen.
    window.addEventListener('popstate', (e) => this._onPopState(e));
    // Pasting a saved URL into an already-open tab is often a same-document
    // navigation (no reload, so init does not run). Follow it unless we just
    // wrote the fragment ourselves. hashchange covers links and history;
    // the Navigation API covers Chromium address-bar fragment replacements
    // that do not always emit hashchange.
    const followPastedHash = () => {
      if ((location.hash || '') === (this._lastWrittenHash || '')) return;
      this._followShareHash();
    };
    window.addEventListener('hashchange', followPastedHash);
    if (typeof window.navigation?.addEventListener === 'function') {
      window.navigation.addEventListener('navigate', () => {
        queueMicrotask(followPastedHash);
      });
    }
    // ⌘K / Ctrl-K opens the command palette from anywhere (once a document is
    // loaded), including the Graph view where the inline header search is hidden.
    window.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && (e.key === 'k' || e.key === 'K')) {
        if (!this.dataLoaded) return;
        e.preventDefault();
        this.togglePalette();
      }
    });
    this.loadSampleManifest().then(() => this._maybeLoadFromUrl());
  }
};

// Behaviour mixins, layered onto a fresh state object. defineProperties (not
// spread) keeps getters lazy, and getOwnPropertyDescriptors preserves their
// enumerable flag so Alpine's reactivity still sees them.
const mixins = [
  lifecycleMixin,
  loadingMixin,
  addFilesMixin,
  derivedMixin,
  accessorsMixin,
  navigationMixin,
  detailPanelMixin,
  searchMixin,
  paletteMixin,
  queryMixin,
  securityMixin,
  licensesMixin,
  compatibilityMixin,
  scopeMixin,
  supplyChainMixin,
  coverageMixin,
  graphMixin,
  rawMixin,
  changelogMixin,
  statisticsMixin,
  impactMixin
];

export function spdxApp() {
  const app = createState();
  for (const mixin of mixins) {
    Object.defineProperties(app, Object.getOwnPropertyDescriptors(mixin));
  }
  return app;
}
