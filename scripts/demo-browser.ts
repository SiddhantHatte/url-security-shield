import { chromium, type Page } from '@playwright/test';
import { createServer } from 'node:http';
import { resolve } from 'node:path';

function startTestServer(): Promise<{ port: number; close: () => Promise<void> }> {
  return new Promise((resolveServer) => {
    const server = createServer((req, res) => {
      const path = (req.url ?? '/').split('?')[0];
      if (path === '/hop1') {
        res.statusCode = 302;
        res.setHeader('Location', '/hop2');
        res.end();
        return;
      }
      if (path === '/hop2') {
        res.statusCode = 302;
        res.setHeader('Location', '/safe-landing');
        res.end();
        return;
      }
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.end(`<!doctype html>
<html>
  <head><title>URL Shield — Live Interactive Test</title></head>
  <body style="font-family:system-ui;padding:36px;background:#0f172a;color:#f8fafc;">
    <h1>URL Security Shield — Live Cursor Demo</h1>
    <p>Current route: <code>${path}</code></p>
    <div style="display:flex;flex-direction:column;gap:12px;max-width:460px;margin-top:20px;">
      <a id="link-safe" href="/hop1" style="padding:12px 16px;background:#1e293b;color:#22c55e;border:1px solid #334155;border-radius:8px;text-decoration:none;">
        1. Test 3-Hop Local Redirect Chain (/hop1 → /hop2 → /safe-landing)
      </a>
      <a id="link-example" href="https://example.com/" style="padding:12px 16px;background:#1e293b;color:#38bdf8;border:1px solid #334155;border-radius:8px;text-decoration:none;">
        2. Test Clean Site (https://example.com/)
      </a>
    </div>
  </body>
</html>`);
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolveServer({
        port,
        close: () => new Promise<void>((r) => server.close(() => r())),
      });
    });
  });
}

async function installVisibleCursor(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const setup = () => {
      if (document.getElementById('__pw_cursor__')) return;
      const cursor = document.createElement('div');
      cursor.id = '__pw_cursor__';
      Object.assign(cursor.style, {
        position: 'fixed',
        left: '0px',
        top: '0px',
        width: '20px',
        height: '20px',
        borderRadius: '50%',
        background: 'rgba(239, 68, 68, 0.85)',
        border: '2px solid #ffffff',
        boxShadow: '0 0 10px rgba(239, 68, 68, 0.8)',
        pointerEvents: 'none',
        zIndex: '2147483647',
        transform: 'translate(-50%, -50%)',
        transition: 'transform 80ms ease-out',
      });
      document.documentElement.appendChild(cursor);

      window.addEventListener('mousemove', (e) => {
        cursor.style.left = `${e.clientX}px`;
        cursor.style.top = `${e.clientY}px`;
      });
      window.addEventListener('mousedown', () => {
        cursor.style.transform = 'translate(-50%, -50%) scale(1.45)';
      });
      window.addEventListener('mouseup', () => {
        cursor.style.transform = 'translate(-50%, -50%) scale(1)';
      });
    };
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', setup);
    } else {
      setup();
    }
  });
}

async function smoothClick(page: Page, selector: string): Promise<void> {
  const loc = page.locator(selector).first();
  await loc.waitFor({ state: 'visible', timeout: 5000 });
  const box = await loc.boundingBox();
  if (!box) return;
  const x = box.x + box.width / 2;
  const y = box.y + box.height / 2;
  await page.mouse.move(x, y, { steps: 25 });
  await page.waitForTimeout(350);
  await page.mouse.down();
  await page.waitForTimeout(120);
  await page.mouse.up();
}

async function main(): Promise<void> {
  const distPath = resolve(process.cwd(), 'dist');
  const srv = await startTestServer();

  const context = await chromium.launchPersistentContext('', {
    headless: false,
    viewport: { width: 1100, height: 760 },
    args: [
      `--disable-extensions-except=${distPath}`,
      `--load-extension=${distPath}`,
    ],
  });

  try {
    let [sw] = context.serviceWorkers();
    if (!sw) {
      sw = await context.waitForEvent('serviceworker', { timeout: 15_000 });
    }
    const extensionId = sw.url().split('/')[2];
    console.log(`Loaded MV3 Extension ID: ${extensionId}`);

    const page = context.pages()[0] ?? (await context.newPage());
    await installVisibleCursor(page);

    // 1. Open test page and click the 3-hop redirect link with visible cursor
    await page.goto(`http://127.0.0.1:${srv.port}/`);
    await page.waitForTimeout(800);
    await smoothClick(page, '#link-safe');
    await page.waitForTimeout(1000);

    // 2. Click the example.com link with visible cursor
    await smoothClick(page, '#link-example');
    await page.waitForTimeout(1200);

    // 3. Open extension warning UI with a live evaluated phishing URL & control cursor
    const uiPage = await context.newPage();
    await installVisibleCursor(uiPage);
    await uiPage.goto(`chrome-extension://${extensionId}/src/ui/popup/popup.html`);

    const testLinks = [
      'https://example.com/',
      'https://login-paypal-security-verify-8829a.xyz/auth',
      'https://xn--pple-43d.com/signin',
      'https://x9k2m7p4q1r8v3z6w5b0.top/update',
    ];

    for (const url of testLinks) {
      const resp = await uiPage.evaluate(async (targetUrl) => {
        return new Promise((resolveMsg) => {
          chrome.runtime.sendMessage({ type: 'EVALUATE_URL', url: targetUrl }, (r) => {
            resolveMsg(r?.verdict ?? null);
          });
        });
      }, url);
      const v = resp as { score1To10?: number; action?: string; opinion?: { u?: number } } | null;
      console.log(`[VERDICT] ${url} -> ${v?.score1To10}/10 (${v?.action}, u=${v?.opinion?.u?.toFixed(2)})`);
    }

    // Store suspicious verdict and open warning.html
    await uiPage.evaluate(async () => {
      const resp = await chrome.runtime.sendMessage({
        type: 'EVALUATE_URL',
        url: 'https://xn--pple-43d.com/signin',
      });
      if (resp?.verdict) {
        await chrome.storage.session.set({ verdict_99999: resp.verdict });
      }
    });

    await uiPage.goto(`chrome-extension://${extensionId}/src/ui/warning/warning.html?tabId=99999`);
    await uiPage.waitForTimeout(1000);

    // Move cursor to toggle Individual Mode -> SOC Analyst Mode and click
    await smoothClick(uiPage, 'button.toggle-btn');
    await uiPage.waitForTimeout(1500);

    // Move cursor over the waterfall rows and Export button
    await smoothClick(uiPage, 'button:has-text("Export STIX 2.1 JSON")');

    console.log('Live cursor demo complete; keeping browser open for 20s...');
    await uiPage.waitForTimeout(20_000);
  } finally {
    await context.close();
    await srv.close();
  }
}

void main();
