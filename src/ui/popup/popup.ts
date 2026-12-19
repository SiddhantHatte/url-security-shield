import type { UrlVerdict } from '../../core/types.ts';
import { canonicalizeUrl } from '../../tier0/canonicalize.ts';
import { renderVerdict } from '../shared/renderVerdict.ts';

let analystMode = false;
let currentVerdict: UrlVerdict | null = null;
let isChecking = false;

const root = document.getElementById('app');
if (!root) throw new Error('Popup root element is missing');

const scanCard = document.createElement('section');
scanCard.className = 'scan-card';

const heading = document.createElement('h1');
heading.className = 'scan-heading';
heading.textContent = 'Check a link';

const description = document.createElement('p');
description.id = 'scan-help';
description.className = 'scan-help';
description.textContent = 'Paste a URL to check it before opening. The page will not be opened. Checking may send its domain to DNS and registration services.';

const form = document.createElement('form');
form.className = 'scan-form';

const label = document.createElement('label');
label.htmlFor = 'scan-url';
label.className = 'scan-label';
label.textContent = 'URL to check';

const input = document.createElement('input');
input.id = 'scan-url';
input.name = 'url';
input.type = 'text';
input.inputMode = 'url';
input.setAttribute('autocomplete', 'url');
input.spellcheck = false;
input.required = true;
input.maxLength = 8192;
input.placeholder = 'https://example.com';
input.setAttribute('aria-describedby', 'scan-help scan-status');

const submit = document.createElement('button');
submit.className = 'btn-primary scan-submit';
submit.type = 'submit';
submit.textContent = 'Check URL';

const status = document.createElement('p');
status.id = 'scan-status';
status.className = 'scan-status';
status.setAttribute('role', 'status');
status.setAttribute('aria-live', 'polite');

form.append(label, input, submit);
scanCard.append(heading, description, form, status);

const result = document.createElement('section');
result.className = 'scan-result';
result.setAttribute('aria-label', 'URL security result');
root.replaceChildren(scanCard, result);

function draw(): void {
  result.replaceChildren();
  if (!currentVerdict) return;
  renderVerdict(result, currentVerdict, {
    analystMode,
    onToggleMode: () => {
      analystMode = !analystMode;
      draw();
    },
  });
}

function setChecking(checking: boolean): void {
  isChecking = checking;
  input.disabled = checking;
  submit.disabled = checking;
  form.setAttribute('aria-busy', String(checking));
  if (checking) status.textContent = 'Checking this URL…';
}

function asWebUrl(value: string): string {
  const trimmed = value.trim();
  if (!trimmed) return '';
  // Treat a bare domain as HTTPS while preserving explicit schemes for validation.
  return /^[a-z][a-z\d+.-]*:/i.test(trimmed) ? trimmed : `https://${trimmed}`;
}

async function checkUrl(rawValue: string): Promise<void> {
  if (isChecking) return;
  const candidate = asWebUrl(rawValue);
  if (!candidate) {
    status.textContent = 'Enter a URL to check.';
    input.focus();
    return;
  }

  const canonical = canonicalizeUrl(candidate);
  if (!canonical.valid || !['http', 'https'].includes(canonical.scheme)) {
    status.textContent = canonical.oversized
      ? 'That URL is too long to check. Use a URL under 8,192 characters.'
      : 'Enter a valid HTTP or HTTPS URL, such as https://example.com.';
    input.focus();
    return;
  }

  setChecking(true);
  try {
    const response = (await chrome.runtime.sendMessage({
      type: 'EVALUATE_URL',
      url: candidate,
    })) as { verdict?: UrlVerdict; error?: string } | undefined;

    if (!response?.verdict) {
      status.textContent = response?.error ?? 'The URL could not be checked. Try again.';
      return;
    }

    currentVerdict = response.verdict;
    input.value = '';
    status.textContent = 'Check complete. Paste another URL above to compare it.';
    draw();
  } catch {
    status.textContent = 'The check could not reach the extension service. Try again.';
  } finally {
    setChecking(false);
  }
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  void checkUrl(input.value);
});

async function init(): Promise<void> {
  if (typeof chrome === 'undefined' || !chrome.tabs) {
    status.textContent = 'Paste a URL above to check it.';
    return;
  }

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id !== undefined) {
      const response = (await chrome.runtime.sendMessage({
        type: 'GET_TAB_VERDICT',
        tabId: tab.id,
      })) as { verdict?: UrlVerdict | null } | undefined;

      if (response?.verdict) {
        currentVerdict = response.verdict;
        status.textContent = 'Current page result. Paste another URL above to check it first.';
        draw();
        return;
      }

      if (tab.url && (tab.url.startsWith('http://') || tab.url.startsWith('https://'))) {
        const evaluated = (await chrome.runtime.sendMessage({
          type: 'EVALUATE_URL',
          url: tab.url,
        })) as { verdict?: UrlVerdict } | undefined;
        if (evaluated?.verdict) {
          currentVerdict = evaluated.verdict;
          status.textContent = 'Current page result. Paste another URL above to check it first.';
          draw();
          return;
        }
      }
    }
  } catch {
    status.textContent = 'Paste a URL above to check it.';
    return;
  }

  status.textContent = 'Paste a URL above to check it before opening.';
}

void init();
