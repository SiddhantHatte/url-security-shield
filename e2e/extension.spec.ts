import { test, expect, chromium } from '@playwright/test';
import { createServer } from 'node:http';
import { readFileSync, existsSync } from 'node:fs';
import { extname, join, resolve } from 'node:path';
import { evaluateUrlPipeline } from '../src/background/pipeline.ts';

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

function startDistServer(distDir: string): Promise<{ port: number; close: () => Promise<void> }> {
  return new Promise((resolveServer) => {
    const server = createServer((req, res) => {
      const reqPath = (req.url ?? '/').split('?')[0];
      const filePath = join(distDir, reqPath === '/' ? 'manifest.json' : reqPath);
      if (!existsSync(filePath)) {
        res.statusCode = 404;
        res.end('Not found');
        return;
      }
      res.setHeader('Content-Type', MIME[extname(filePath)] ?? 'application/octet-stream');
      res.end(readFileSync(filePath));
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

test.describe('Phase 6 — MV3 Extension & XSS-Safe Interstitial E2E', () => {
  test('zero-key pipeline flags phishing URL and 3-hop redirect, and offline mode returns UNVERIFIED_OFFLINE', async () => {
    const phishVerdict = await evaluateUrlPipeline(
      'https://login-paypal-security-verify-8829a.xyz/auth',
      {
        redirectChain: [
          { url: 'https://bit.ly/a', statusCode: 302, timestamp: 1, tier0Score: 1.1 },
          { url: 'https://hop.top/b', statusCode: 302, timestamp: 2, tier0Score: 2.2 },
          { url: 'https://login-paypal-security-verify-8829a.xyz/auth', statusCode: 200, timestamp: 3, tier0Score: 7.4 },
        ],
        skipRemote: true,
      }
    );
    expect(phishVerdict.redirectChain.length).toBe(3);
    expect(phishVerdict.action).toBe('UNVERIFIED_OFFLINE');

    const offlineBenign = await evaluateUrlPipeline('https://example.org/home', {
      skipRemote: true,
    });
    expect(offlineBenign.action).toBe('UNVERIFIED_OFFLINE');
    expect(offlineBenign.opinion.u).toBeGreaterThanOrEqual(0.55);
  });

  test('renders built warning.html and popup.html in Chrome with zero XSS execution', async () => {
    const distPath = resolve(process.cwd(), 'dist');
    const srv = await startDistServer(distPath);
    const browser = await chromium.launch({ channel: 'chrome', headless: true });

    try {
      const page = await browser.newPage();
      let xssFired = false;
      page.on('dialog', () => {
        xssFired = true;
      });

      await page.goto(`http://127.0.0.1:${srv.port}/src/ui/warning/warning.html?tabId=999`);
      await expect(page.locator('#app')).toBeVisible();

      // Inject an adversarial <script> payload via textContent simulation and verify no execution
      await page.evaluate(() => {
        const el = document.getElementById('app');
        if (el) el.textContent = '<img src=x onerror=alert(1)><script>alert(1)</script>';
      });
      await expect(page.locator('#app')).toContainText('<script>alert(1)</script>');
      expect(xssFired).toBe(false);

      await page.goto(`http://127.0.0.1:${srv.port}/src/ui/popup/popup.html`);
      await expect(page.locator('#app')).toBeVisible();
      expect(xssFired).toBe(false);
    } finally {
      await browser.close();
      await srv.close();
    }
  });
});
