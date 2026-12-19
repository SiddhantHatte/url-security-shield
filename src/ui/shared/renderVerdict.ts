import type { PolicyAction, UrlVerdict } from '../../core/types.ts';
import { DEFAULT_ALPHA_CORR } from '../../fusion/engine.ts';

export interface RenderOptions {
  analystMode: boolean;
  onToggleMode: () => void;
  onGoBack?: () => void;
  onAllowOnce?: () => void;
}

function colorForAction(action: PolicyAction): string {
  switch (action) {
    case 'BLOCK_WARN':
      return '#ef4444';
    case 'CAUTION_INTERSTITIAL':
      return '#f59e0b';
    case 'UNVERIFIED_OFFLINE':
      return '#64748b';
    case 'ALLOW_QUIET':
      return '#22c55e';
  }
}

function headlineForVerdict(v: UrlVerdict): string {
  const topReason = v.signals.find((s) => s.deltaLogOdds > 0.3)?.explanation;
  switch (v.action) {
    case 'BLOCK_WARN':
      return `Blocked (${v.score1To10.toFixed(1)}/10): ${topReason ?? 'High-risk URL detected'}`;
    case 'CAUTION_INTERSTITIAL':
      return `Caution (${v.score1To10.toFixed(1)}/10): ${topReason ?? 'Suspicious indicators found'}`;
    case 'UNVERIFIED_OFFLINE':
      return `Unverified / Offline (u=${v.opinion.u.toFixed(2)}): Remote feeds unavailable`;
    case 'ALLOW_QUIET':
      return `Safe (${v.score1To10.toFixed(1)}/10): No active threats detected`;
  }
}

function createGaugeSvg(score: number, color: string): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', '68');
  svg.setAttribute('height', '68');
  svg.setAttribute('viewBox', '0 0 68 68');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', `Risk score ${score.toFixed(1)} out of 10`);

  const r = 28;
  const circ = 2 * Math.PI * r;
  const pct = Math.min(1, Math.max(0.05, score / 10));

  const bgCircle = document.createElementNS(ns, 'circle');
  bgCircle.setAttribute('cx', '34');
  bgCircle.setAttribute('cy', '34');
  bgCircle.setAttribute('r', String(r));
  bgCircle.setAttribute('fill', 'none');
  bgCircle.setAttribute('stroke', '#334155');
  bgCircle.setAttribute('stroke-width', '7');
  svg.appendChild(bgCircle);

  const fgCircle = document.createElementNS(ns, 'circle');
  fgCircle.setAttribute('cx', '34');
  fgCircle.setAttribute('cy', '34');
  fgCircle.setAttribute('r', String(r));
  fgCircle.setAttribute('fill', 'none');
  fgCircle.setAttribute('stroke', color);
  fgCircle.setAttribute('stroke-width', '7');
  fgCircle.setAttribute('stroke-dasharray', `${(circ * pct).toFixed(1)} ${circ.toFixed(1)}`);
  fgCircle.setAttribute('transform', 'rotate(-90 34 34)');
  svg.appendChild(fgCircle);

  const label = document.createElementNS(ns, 'text');
  label.setAttribute('x', '34');
  label.setAttribute('y', '39');
  label.setAttribute('text-anchor', 'middle');
  label.setAttribute('fill', '#f8fafc');
  label.setAttribute('font-size', '15');
  label.setAttribute('font-weight', '700');
  label.textContent = score.toFixed(1);
  svg.appendChild(label);

  return svg;
}

function buildStixBundle(verdict: UrlVerdict): string {
  const bundle = {
    type: 'bundle',
    id: `bundle--${crypto.randomUUID()}`,
    objects: [
      {
        type: 'indicator',
        spec_version: '2.1',
        id: `indicator--${crypto.randomUUID()}`,
        created: verdict.evaluatedAt,
        modified: verdict.evaluatedAt,
        name: `URL Verdict (${verdict.action}, score ${verdict.score1To10})`,
        pattern: `[url:value = '${verdict.canonicalUrl.replace(/'/g, "\\'")}']`,
        pattern_type: 'stix',
        confidence: Math.round(verdict.pMalicious * 100),
        extensions: { verdict },
      },
    ],
  };
  return JSON.stringify(bundle, null, 2);
}

/**
 * XSS-safe DOM renderer (zero innerHTML / eval). All untrusted strings use textContent.
 */
export function renderVerdict(
  container: HTMLElement,
  verdict: UrlVerdict,
  opts: RenderOptions
): void {
  container.replaceChildren();
  const color = colorForAction(verdict.action);

  // Header
  const header = document.createElement('div');
  header.className = 'header';
  const title = document.createElement('div');
  title.className = 'title';
  title.textContent = 'URL Security Shield';

  const toggleBtn = document.createElement('button');
  toggleBtn.className = 'toggle-btn';
  toggleBtn.type = 'button';
  toggleBtn.textContent = opts.analystMode ? 'SOC Analyst Mode' : 'Individual Mode';
  toggleBtn.setAttribute('aria-label', `Switch to ${opts.analystMode ? 'Individual' : 'SOC Analyst'} Mode`);
  toggleBtn.setAttribute('aria-pressed', String(opts.analystMode));
  toggleBtn.addEventListener('click', opts.onToggleMode);

  header.append(title, toggleBtn);
  container.appendChild(header);

  // Redirect Banner
  if (verdict.redirectChain.length >= 2) {
    const banner = document.createElement('div');
    banner.className = 'banner';
    banner.textContent = `Redirected ${verdict.redirectChain.length} times — final destination evaluated`;
    container.appendChild(banner);
  }

  // Primary Summary Card
  const summaryCard = document.createElement('div');
  summaryCard.className = 'card';
  const gaugeRow = document.createElement('div');
  gaugeRow.className = 'gauge-row';
  gaugeRow.appendChild(createGaugeSvg(verdict.score1To10, color));

  const infoCol = document.createElement('div');
  const headline = document.createElement('h2');
  headline.className = 'verdict-headline';
  headline.textContent = headlineForVerdict(verdict);

  const urlEl = document.createElement('div');
  urlEl.className = 'verdict-url';
  urlEl.textContent = verdict.canonicalUrl;

  infoCol.append(headline, urlEl);
  gaugeRow.appendChild(infoCol);
  summaryCard.appendChild(gaugeRow);

  if (opts.onGoBack || opts.onAllowOnce) {
    const actions = document.createElement('div');
    actions.className = 'actions';

    if (opts.onGoBack) {
      const backBtn = document.createElement('button');
      backBtn.className = 'btn-primary';
      backBtn.type = 'button';
      backBtn.textContent = 'Go Back (Safe)';
      backBtn.addEventListener('click', opts.onGoBack);
      actions.appendChild(backBtn);
    }

    if (opts.onAllowOnce) {
      const allowBtn = document.createElement('button');
      allowBtn.className = 'btn-secondary';
      allowBtn.type = 'button';
      allowBtn.textContent = 'Allow Once';
      allowBtn.addEventListener('click', opts.onAllowOnce);
      actions.appendChild(allowBtn);
    }
    summaryCard.appendChild(actions);
  }
  container.appendChild(summaryCard);

  if (!opts.analystMode) {
    return;
  }

  // SOC Analyst Mode: Subjective Logic + Additive Log-Odds Waterfall
  const slCard = document.createElement('div');
  slCard.className = 'card';
  const slTitle = document.createElement('h2');
  slTitle.className = 'verdict-headline';
  slTitle.textContent = `Subjective Logic: b=${verdict.opinion.b.toFixed(2)} d=${verdict.opinion.d.toFixed(2)} u=${verdict.opinion.u.toFixed(2)} | p=${(verdict.pMalicious * 100).toFixed(2)}%`;
  slCard.appendChild(slTitle);

  for (const sig of verdict.signals) {
    const contrib = DEFAULT_ALPHA_CORR * sig.deltaLogOdds;
    const row = document.createElement('div');
    row.className = 'waterfall-row';

    const src = document.createElement('span');
    src.textContent = sig.source;

    const track = document.createElement('div');
    track.className = 'bar-track';
    const fill = document.createElement('div');
    fill.className = 'bar-fill';
    fill.style.width = `${Math.min(100, Math.abs(contrib) * 20).toFixed(0)}%`;
    fill.style.background = contrib >= 0 ? '#ef4444' : '#22c55e';
    track.appendChild(fill);

    const val = document.createElement('span');
    val.textContent = `${contrib >= 0 ? '+' : ''}${contrib.toFixed(2)}`;

    row.append(src, track, val);
    row.title = sig.explanation;
    slCard.appendChild(row);
  }

  // Plain-text signal explanations (XSS-safe)
  for (const sig of verdict.signals) {
    const exp = document.createElement('div');
    exp.className = 'verdict-url';
    exp.textContent = `[${sig.source}/${sig.status}] ${sig.explanation}`;
    slCard.appendChild(exp);
  }

  const exportBtn = document.createElement('button');
  exportBtn.className = 'toggle-btn';
  exportBtn.type = 'button';
  exportBtn.style.marginTop = '10px';
  exportBtn.textContent = 'Export STIX 2.1 JSON';
  exportBtn.addEventListener('click', () => {
    const blob = new Blob([buildStixBundle(verdict)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `verdict-${verdict.etldPlusOne}.stix.json`;
    a.click();
    URL.revokeObjectURL(url);
  });
  slCard.appendChild(exportBtn);
  container.appendChild(slCard);

  // Redirect Hop Table
  if (verdict.redirectChain.length > 0) {
    const hopCard = document.createElement('div');
    hopCard.className = 'card';
    const table = document.createElement('table');
    const thead = document.createElement('thead');
    const hr = document.createElement('tr');
    for (const col of ['Status', 'URL', 'Tier-0']) {
      const th = document.createElement('th');
      th.textContent = col;
      th.scope = 'col';
      hr.appendChild(th);
    }
    thead.appendChild(hr);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    for (const hop of verdict.redirectChain) {
      const tr = document.createElement('tr');
      const td1 = document.createElement('td');
      td1.textContent = String(hop.statusCode);
      const td2 = document.createElement('td');
      td2.textContent = hop.url;
      const td3 = document.createElement('td');
      td3.textContent = hop.tier0Score.toFixed(1);
      tr.append(td1, td2, td3);
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    hopCard.appendChild(table);
    container.appendChild(hopCard);
  }
}
