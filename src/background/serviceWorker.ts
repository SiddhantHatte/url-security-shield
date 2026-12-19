import { z } from 'zod';
import type { RedirectHop, UrlVerdict } from '../core/types.ts';
import { ChromeMv3Adapter } from '../platform/adapter.ts';
import { BloomFilter } from '../tier0/bloom.ts';
import { canonicalizeUrl } from '../tier0/canonicalize.ts';
import { scoreLexicalSignal } from '../tier0/lexical.ts';
import { loadBloomSnapshot } from '../tier1/cache.ts';
import { syncPhishuntFeed } from '../tier2/adapters/phishunt.ts';
import { evaluateUrlPipeline } from './pipeline.ts';
import { fuseSignals } from '../fusion/engine.ts';

const platform = new ChromeMv3Adapter();
let activeBloom = new BloomFilter(10_000, 1e-4);
const allowOnceDomains = new Set<string>();

const RuntimeMessageSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('GET_TAB_VERDICT'), tabId: z.number().int().nonnegative() }),
  z.object({ type: z.literal('EVALUATE_URL'), url: z.string().min(1).max(8192) }),
  z.object({ type: z.literal('ALLOW_ONCE'), etldPlusOne: z.string().min(1), tabId: z.number().int().optional() }),
]);

async function initBloom(): Promise<void> {
  try {
    const buf = await loadBloomSnapshot();
    if (buf) {
      activeBloom = BloomFilter.fromBuffer(buf);
    }
  } catch {
    // Keep empty BloomFilter
  }
}

async function getChain(tabId: number): Promise<RedirectHop[]> {
  const key = `redirect_chain_${tabId}`;
  const res = await chrome.storage.session.get(key);
  return (res[key] as RedirectHop[] | undefined) ?? [];
}

async function setChain(tabId: number, chain: RedirectHop[]): Promise<void> {
  await chrome.storage.session.set({ [`redirect_chain_${tabId}`]: chain });
}

async function setTabVerdict(tabId: number, verdict: UrlVerdict): Promise<void> {
  await chrome.storage.session.set({ [`verdict_${tabId}`]: verdict });
}

function sessionRuleIdForTab(tabId: number): number {
  return (tabId % 4500) + 1;
}

if (typeof chrome !== 'undefined' && chrome.runtime) {
  void initBloom();

  chrome.alarms?.create('phishunt-sync', { periodInMinutes: 60 });
  chrome.alarms?.onAlarm.addListener((alarm) => {
    if (alarm.name === 'phishunt-sync') {
      void syncPhishuntFeed()
        .then(async (res) => {
          activeBloom = res.bloom;
          const rules = res.topDomains.map((dom, idx) => ({
            id: idx + 10_000,
            urlFilter: `||${dom}^`,
          }));
          await platform.syncDynamicBlockRules(rules);
        })
        .catch(() => {});
    }
  });

  chrome.webNavigation?.onBeforeNavigate.addListener((details) => {
    if (details.frameId !== 0 || details.tabId < 0) return;
    if (!details.url.startsWith('http://') && !details.url.startsWith('https://')) return;

    const canon = canonicalizeUrl(details.url);
    if (allowOnceDomains.has(canon.etldPlusOne)) return;

    const initialHop: RedirectHop = {
      url: details.url,
      statusCode: 0,
      timestamp: Date.now(),
      tier0Score: 1,
    };

    void (async () => {
      await setChain(details.tabId, [initialHop]);
      const verdict = await evaluateUrlPipeline(details.url, {
        bloom: activeBloom,
        redirectChain: [initialHop],
      });
      await setTabVerdict(details.tabId, verdict);
      if (verdict.action === 'BLOCK_WARN') {
        await platform.upsertSessionBlockRule(
          sessionRuleIdForTab(details.tabId),
          `||${canon.hostname}^`,
          details.tabId,
          `/src/ui/warning/warning.html?tabId=${details.tabId}`
        );
      }
    })();
  });

  chrome.webRequest?.onBeforeRedirect.addListener(
    (details) => {
      if (details.type !== 'main_frame' || details.tabId < 0) return;
      void (async () => {
        const chain = await getChain(details.tabId);
        const canon = canonicalizeUrl(details.redirectUrl);
        const lexSig = scoreLexicalSignal(canon, chain.length + 1);
        const tier0Verdict = fuseSignals({
          canonicalUrl: canon.canonicalUrl,
          etldPlusOne: canon.etldPlusOne,
          signals: [lexSig],
          pipelineTier: 'TIER_0',
          totalLatencyMs: lexSig.latencyMs,
        });

        const hop: RedirectHop = {
          url: details.redirectUrl,
          statusCode: details.statusCode,
          timestamp: Date.now(),
          tier0Score: tier0Verdict.score1To10,
        };
        const updatedChain = [...chain, hop];
        await setChain(details.tabId, updatedChain);

        if (tier0Verdict.action === 'BLOCK_WARN' && !allowOnceDomains.has(canon.etldPlusOne)) {
          await setTabVerdict(details.tabId, { ...tier0Verdict, redirectChain: updatedChain });
          await platform.upsertSessionBlockRule(
            sessionRuleIdForTab(details.tabId),
            `||${canon.hostname}^`,
            details.tabId,
            `/src/ui/warning/warning.html?tabId=${details.tabId}`
          );
        }
      })();
    },
    { urls: ['<all_urls>'], types: ['main_frame'] }
  );

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id) {
      sendResponse({ error: 'Unauthorized sender' });
      return false;
    }

    const parsed = RuntimeMessageSchema.safeParse(message);
    if (!parsed.success) {
      sendResponse({ error: 'Invalid message payload' });
      return false;
    }

    const msg = parsed.data;
    if (msg.type === 'GET_TAB_VERDICT') {
      void chrome.storage.session.get(`verdict_${msg.tabId}`).then((res) => {
        sendResponse({ verdict: res[`verdict_${msg.tabId}`] ?? null });
      });
      return true;
    }

    if (msg.type === 'EVALUATE_URL') {
      void evaluateUrlPipeline(msg.url, { bloom: activeBloom }).then((verdict) => {
        sendResponse({ verdict });
      });
      return true;
    }

    if (msg.type === 'ALLOW_ONCE') {
      allowOnceDomains.add(msg.etldPlusOne);
      if (msg.tabId !== undefined) {
        void platform.removeSessionRules([sessionRuleIdForTab(msg.tabId)]).then(() => {
          sendResponse({ ok: true });
        });
        return true;
      }
      sendResponse({ ok: true });
      return false;
    }

    return false;
  });
}
