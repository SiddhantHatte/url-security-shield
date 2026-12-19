# Zero-Budget Multi-Source URL Security Shield

Chrome Manifest V3 URL security extension combining local Bloom filters, lexical zero-day heuristics, correlation-dampened Bayesian log-odds, and Subjective Logic uncertainty tracking.

## Quick Start

```bash
npm install
npm run typecheck
npm test
npm run build
```

Load `dist/` as an unpacked extension in `chrome://extensions` (Developer mode), or run the live Playwright demo:

```bash
npx tsx scripts/demo-browser.ts
```

