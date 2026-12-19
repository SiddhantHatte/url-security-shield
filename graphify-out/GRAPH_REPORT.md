# Graph Report - extension  (2026-12-19)

## Corpus Check
- 34 files · ~11,897 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 126 nodes · 258 edges · 9 communities detected
- Extraction: 84% EXTRACTED · 16% INFERRED · 0% AMBIGUOUS · INFERRED: 40 edges (avg confidence: 0.8)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- [[_COMMUNITY_Community 0|Community 0]]
- [[_COMMUNITY_Community 1|Community 1]]
- [[_COMMUNITY_Community 2|Community 2]]
- [[_COMMUNITY_Community 3|Community 3]]
- [[_COMMUNITY_Community 4|Community 4]]
- [[_COMMUNITY_Community 5|Community 5]]
- [[_COMMUNITY_Community 6|Community 6]]
- [[_COMMUNITY_Community 7|Community 7]]
- [[_COMMUNITY_Community 8|Community 8]]

## God Nodes (most connected - your core abstractions)
1. `vacuousOpinion()` - 11 edges
2. `main()` - 10 edges
3. `runRemoteAdapters()` - 9 edges
4. `evaluateUrlPipeline()` - 8 edges
5. `makeOpinion()` - 7 edges
6. `BloomFilter` - 7 edges
7. `fuseSignals()` - 6 edges
8. `renderVerdict()` - 6 edges
9. `normalizeVirusTotal()` - 5 edges
10. `normalizeUrlhaus()` - 5 edges

## Surprising Connections (you probably didn't know these)
- `main()` --calls--> `canonicalizeUrl()`  [INFERRED]
  scripts\evaluate.ts → src\tier0\canonicalize.ts
- `main()` --calls--> `fuseSignals()`  [INFERRED]
  scripts\evaluate.ts → src\fusion\engine.ts
- `main()` --calls--> `normalizeRdapAge()`  [INFERRED]
  scripts\evaluate.ts → src\fusion\engine.ts
- `main()` --calls--> `normalizeDmarc()`  [INFERRED]
  scripts\evaluate.ts → src\fusion\engine.ts
- `main()` --calls--> `normalizeVirusTotal()`  [INFERRED]
  scripts\evaluate.ts → src\fusion\engine.ts

## Communities

### Community 0 - "Community 0"
Cohesion: 0.12
Nodes (7): syncPhishuntFeed(), initBloom(), BloomFilter, dualHash32(), fnv1a_32(), murmur3_32(), canonicalizeUrl()

### Community 1 - "Community 1"
Cohesion: 0.19
Nodes (21): queryUrlhausSignal(), queryAbuseIpDbSignal(), runRemoteAdapters(), queryRdapSignal(), queryUrlscanSignal(), encodeVtUrlId(), queryVirusTotalSignal(), cumulativeFuse() (+13 more)

### Community 2 - "Community 2"
Cohesion: 0.3
Nodes (3): lookupDohSummary(), parseDmarcPolicy(), queryDohRecord()

### Community 3 - "Community 3"
Cohesion: 0.23
Nodes (11): asWebUrl(), checkUrl(), draw(), init(), setChecking(), colorForAction(), createGaugeSvg(), headlineForVerdict() (+3 more)

### Community 4 - "Community 4"
Cohesion: 0.2
Nodes (2): ChromeMv3Adapter, FirefoxMv3Adapter

### Community 5 - "Community 5"
Cohesion: 0.33
Nodes (9): computeRocAuc(), generateDomainDisjointDataset(), main(), mulberry32(), damerauLevenshtein(), extractLexicalFeatures(), scoreLexicalSignal(), shannonEntropy() (+1 more)

### Community 6 - "Community 6"
Cohesion: 0.46
Nodes (7): evaluateUrlPipeline(), computeTtlMs(), getCachedVerdict(), loadBloomSnapshot(), openDb(), putCachedVerdict(), saveBloomSnapshot()

### Community 7 - "Community 7"
Cohesion: 0.6
Nodes (5): decryptApiKey(), deriveAesKey(), encryptApiKey(), fromB64(), toB64()

### Community 8 - "Community 8"
Cohesion: 0.7
Nodes (4): installVisibleCursor(), main(), smoothClick(), startTestServer()

## Knowledge Gaps
- **Thin community `Community 4`** (11 nodes): `ChromeMv3Adapter`, `.hasOptionalHostPermission()`, `.removeSessionRules()`, `.syncDynamicBlockRules()`, `.upsertSessionBlockRule()`, `FirefoxMv3Adapter`, `.hasOptionalHostPermission()`, `.removeSessionRules()`, `.syncDynamicBlockRules()`, `.upsertSessionBlockRule()`, `adapter.ts`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Are the 8 inferred relationships involving `vacuousOpinion()` (e.g. with `evaluateUrlPipeline()` and `dohSummaryToSignal()`) actually correct?**
  _`vacuousOpinion()` has 8 INFERRED edges - model-reasoned connections that need verification._
- **Are the 7 inferred relationships involving `main()` (e.g. with `canonicalizeUrl()` and `scoreLexicalSignal()`) actually correct?**
  _`main()` has 7 INFERRED edges - model-reasoned connections that need verification._
- **Are the 8 inferred relationships involving `runRemoteAdapters()` (e.g. with `evaluateUrlPipeline()` and `lookupDohSummary()`) actually correct?**
  _`runRemoteAdapters()` has 8 INFERRED edges - model-reasoned connections that need verification._
- **Are the 7 inferred relationships involving `evaluateUrlPipeline()` (e.g. with `canonicalizeUrl()` and `scoreLexicalSignal()`) actually correct?**
  _`evaluateUrlPipeline()` has 7 INFERRED edges - model-reasoned connections that need verification._
- **Should `Community 0` be split into smaller, more focused modules?**
  _Cohesion score 0.12 - nodes in this community are weakly interconnected._