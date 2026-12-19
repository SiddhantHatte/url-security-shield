import type { UrlVerdict } from '../../core/types.ts';
import { renderVerdict } from '../shared/renderVerdict.ts';

let analystMode = false;
let currentVerdict: UrlVerdict | null = null;
let targetTabId: number | undefined;

function draw(): void {
  const root = document.getElementById('app');
  if (!root || !currentVerdict) return;
  const verdict = currentVerdict;

  renderVerdict(root, verdict, {
    analystMode,
    onToggleMode: () => {
      analystMode = !analystMode;
      draw();
    },
    onGoBack: () => {
      window.history.back();
    },
    onAllowOnce: () => {
      if (typeof chrome !== 'undefined' && chrome.runtime) {
        void chrome.runtime.sendMessage({
          type: 'ALLOW_ONCE',
          etldPlusOne: verdict.etldPlusOne,
          tabId: targetTabId,
        }).then(() => {
          window.location.href = verdict.canonicalUrl;
        });
      }
    },
  });
}

async function init(): Promise<void> {
  const params = new URLSearchParams(window.location.search);
  const tabIdParam = params.get('tabId');
  if (tabIdParam) {
    const parsed = Number.parseInt(tabIdParam, 10);
    if (!Number.isNaN(parsed)) targetTabId = parsed;
  }

  if (typeof chrome !== 'undefined' && chrome.runtime && targetTabId !== undefined) {
    const resp = (await chrome.runtime.sendMessage({
      type: 'GET_TAB_VERDICT',
      tabId: targetTabId,
    })) as { verdict?: UrlVerdict | null } | undefined;
    if (resp?.verdict) {
      currentVerdict = resp.verdict;
      draw();
      return;
    }
  }

  const root = document.getElementById('app');
  if (root) {
    root.textContent = 'Navigation was blocked by URL Security Shield.';
  }
}

void init();
