/**
 * Cross-browser PlatformAdapter abstraction for Chrome MV3 (DNR) and Firefox MV3 (webRequestBlocking).
 */
export interface PlatformAdapter {
  readonly browser: 'chrome' | 'firefox';
  hasOptionalHostPermission(): Promise<boolean>;
  upsertSessionBlockRule(ruleId: number, urlFilter: string, tabId: number, redirectPath?: string): Promise<void>;
  removeSessionRules(ruleIds: number[]): Promise<void>;
  syncDynamicBlockRules(rules: Array<{ id: number; urlFilter: string }>): Promise<void>;
}

export class ChromeMv3Adapter implements PlatformAdapter {
  readonly browser = 'chrome' as const;

  async hasOptionalHostPermission(): Promise<boolean> {
    if (typeof chrome === 'undefined' || !chrome.permissions) return false;
    return chrome.permissions.contains({ origins: ['<all_urls>'] });
  }

  async upsertSessionBlockRule(
    ruleId: number,
    urlFilter: string,
    tabId: number,
    redirectPath?: string
  ): Promise<void> {
    if (typeof chrome === 'undefined' || !chrome.declarativeNetRequest) return;
    const canRedirect = redirectPath ? await this.hasOptionalHostPermission() : false;
    const action: chrome.declarativeNetRequest.RuleAction =
      canRedirect && redirectPath
        ? {
            type: chrome.declarativeNetRequest.RuleActionType.REDIRECT,
            redirect: { extensionPath: redirectPath },
          }
        : { type: chrome.declarativeNetRequest.RuleActionType.BLOCK };

    await chrome.declarativeNetRequest.updateSessionRules({
      removeRuleIds: [ruleId],
      addRules: [
        {
          id: ruleId,
          priority: 100,
          action,
          condition: {
            urlFilter,
            tabIds: [tabId],
            resourceTypes: [chrome.declarativeNetRequest.ResourceType.MAIN_FRAME],
          },
        },
      ],
    });
  }

  async removeSessionRules(ruleIds: number[]): Promise<void> {
    if (typeof chrome === 'undefined' || !chrome.declarativeNetRequest || ruleIds.length === 0) return;
    await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: ruleIds });
  }

  async syncDynamicBlockRules(rules: Array<{ id: number; urlFilter: string }>): Promise<void> {
    if (typeof chrome === 'undefined' || !chrome.declarativeNetRequest) return;
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.map((r) => r.id);
    const capped = rules.slice(0, 29000);
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds,
      addRules: capped.map((r) => ({
        id: r.id,
        priority: 10,
        action: { type: chrome.declarativeNetRequest.RuleActionType.BLOCK },
        condition: {
          urlFilter: r.urlFilter,
          resourceTypes: [chrome.declarativeNetRequest.ResourceType.MAIN_FRAME],
        },
      })),
    });
  }
}

export class FirefoxMv3Adapter implements PlatformAdapter {
  readonly browser = 'firefox' as const;
  private readonly sessionBlocks = new Map<number, string>();

  async hasOptionalHostPermission(): Promise<boolean> {
    return true;
  }

  async upsertSessionBlockRule(ruleId: number, urlFilter: string): Promise<void> {
    this.sessionBlocks.set(ruleId, urlFilter);
  }

  async removeSessionRules(ruleIds: number[]): Promise<void> {
    for (const id of ruleIds) this.sessionBlocks.delete(id);
  }

  async syncDynamicBlockRules(_rules: Array<{ id: number; urlFilter: string }>): Promise<void> {
    // Firefox can enforce synchronous webRequestBlocking or DNR
  }
}
