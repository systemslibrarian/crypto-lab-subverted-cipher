import 'crypto-lab-hidden-bit/experiments/style.css';
import './style.css';
import { renderHonestPanel } from './ui/honestPanel.js';
import { renderWorkbench } from './ui/workbench.js';
import { renderBudgetPanel } from './ui/budgetPanel.js';
import { renderUniquePanel } from './ui/uniquePanel.js';
import { mountSubvertedChallenge } from './student-challenge.js';
import { readingSectionMarkup } from './reading.js';

type PanelKey = 'honest' | 'swap' | 'iv' | 'bias' | 'budget' | 'unique' | 'challenge';

const renderers: Record<PanelKey, (root: HTMLElement) => void> = {
  honest: renderHonestPanel,
  swap: (root) => renderWorkbench(root, 'swap'),
  iv: (root) => renderWorkbench(root, 'iv'),
  bias: (root) => renderWorkbench(root, 'bias'),
  budget: renderBudgetPanel,
  unique: renderUniquePanel,
  challenge: (root) => { mountSubvertedChallenge(root); },
};

const rendered = new Set<PanelKey>();

function panelEl(key: PanelKey): HTMLElement {
  return document.getElementById(`panel-${key}`) as HTMLElement;
}

/** Panels render lazily, on first activation: a tab never clicked is a panel never in the DOM. */
function ensureRendered(key: PanelKey): void {
  if (rendered.has(key)) return;
  renderers[key](panelEl(key));
  if (key === 'challenge') document.getElementById('tab-challenge')?.setAttribute('aria-controls', 'challenge');
  rendered.add(key);
}

function selectTab(key: PanelKey): void {
  const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('.tab-btn'));
  for (const tab of tabs) {
    const isActive = tab.dataset.panel === key;
    tab.setAttribute('aria-selected', String(isActive));
    tab.tabIndex = isActive ? 0 : -1;
    tab.classList.toggle('active', isActive);
    panelEl(tab.dataset.panel as PanelKey).hidden = !isActive;
  }
  ensureRendered(key);
}

const challengeHashes = new Set(['#challenge', '#student-adversary', '#attack-challenge']);

/** A tab the reader opens: the Challenge tab puts #challenge in the address, any other tab takes it out again. */
function openTabByHand(key: PanelKey): void {
  selectTab(key);
  const onChallenge = challengeHashes.has(location.hash) || location.hash.startsWith('#share=');
  if (key === 'challenge' && !onChallenge) history.replaceState(null, '', '#challenge');
  else if (key !== 'challenge' && onChallenge) history.replaceState(null, '', location.pathname + location.search);
}

function wireTabs(): void {
  const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('.tab-btn'));
  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => openTabByHand(tab.dataset.panel as PanelKey));
    // Roving-tabindex arrow-key navigation across the tablist (WAI-ARIA pattern).
    tab.addEventListener('keydown', (e) => {
      let next = -1;
      if (e.key === 'ArrowRight') next = (i + 1) % tabs.length;
      else if (e.key === 'ArrowLeft') next = (i - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') next = 0;
      else if (e.key === 'End') next = tabs.length - 1;
      if (next >= 0) {
        e.preventDefault();
        tabs[next]!.focus();
        openTabByHand(tabs[next]!.dataset.panel as PanelKey);
      }
    });
  });
}

wireTabs();
selectTab('honest');

const reading = document.getElementById('lecture-reading');
if (reading) reading.innerHTML = readingSectionMarkup();

function activateChallengeHash(): void {
  const shared = location.hash.startsWith('#share=');
  if (!shared && !challengeHashes.has(location.hash)) return;
  selectTab('challenge');
  if (!shared && location.hash !== '#challenge') history.replaceState(null, '', '#challenge');
  requestAnimationFrame(() => document.getElementById('challenge')?.scrollIntoView({ block: 'start' }));
}
window.addEventListener('hashchange', activateChallengeHash);
activateChallengeHash();
