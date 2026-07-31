# SentinelWatch Frontend Audit Report

**Scope:** Full frontend audit and refactoring of the SentinelWatch SOC platform (`D:\sentinelwatch`)
**Date:** 2026-07-31
**Verification:** `npm run lint` (`tsc --noEmit`) clean · `npm run build` succeeds (Vite production + esbuild `server.cjs`) · all 6 pages and 4 modals lazy-split into on-demand chunks.

---

## 1. Components Reviewed

Every component, hook, util, service, and style file was read and inventoried before this refactor.

| Area | Files |
|---|---|
| Pages (6) | `DashboardOverview`, `LogViewer`, `IpIntelligence`, `AttackReplay`, `AlertRules`, `ArchitectureShowcase` |
| Modals / drawers (4) | `PayloadInspector`, `AiAnalystDrawer`, `LogIngestionModal`, `JwtAuthModal` |
| Shell | `App.tsx` (composition root), `Header` |
| UI primitives (16) | `Badge`, `Card`, `EmptyState`, `ErrorState`, `ModalShell`, `ModalHeader`, `PageHeader`, `Pagination`, `Skeleton`, `Toast`, `Panel`, `SearchInput`, `FilterSelect`, `MetricCard`, `CopyButton`, `TabSkeleton` |
| Hooks (5) | `useSentinelWatchData`, `useDialog`, `usePagination`, `useDebouncedValue`, `useCopyToClipboard` |
| Utils / services (6) | `colorMeta`, `decoder`, `exporter`, `parser`, `classifier`, `api` |
| Styles | `index.css` (`@theme` design tokens, focus rings, reduced-motion, scrollbars) |

**Pre-existing strengths retained:** shared `colorMeta` tone/hex maps, `ModalShell`-based dialogs, debounced filters, client-side pagination, honest loading/empty/error states, sr-only table captions, `aria-live` counters.

**Found this round:** `App.tsx` was an 11.6 KB monolith with duplicated handlers and inline cross-view logic; `api.ts` used a fragile `this.recalculateIpProfiles()` object-method pattern; copy-to-clipboard logic was duplicated in 4 components; `useDialog` had no focus trap; dead exports remained in `decoder.ts` (`analyzePayload`, `recursiveUrlDecode`, `extractSuspiciousTokens`, `safeHtmlEntityDecode`), `types.ts` (`DecodedPayloadLayer`), and `exporter.ts` (`exportLogsToJson/Csv`, `downloadBlob`); the `motion` dependency was unused; hardcoded hex backgrounds (`#0c0c0e`, `#16161a`, `#111114`, `#1c1c21`) were scattered across 20+ files instead of design tokens.

## 2. Refactoring Performed

| Change | Detail |
|---|---|
| `useSentinelWatchData` hook (new) | Centralizes data fetching, filter debouncing, toast management, and every cross-view handler (simulate, reset, ingest, IP status, AI, replay, export md/pdf, alert rule create/toggle/status) as referentially-stable `useCallback`s. Owns `activeTab` and exports the `Tab` union type. |
| `App.tsx` rewrite | Thin composition root: consumes the hook, `React.lazy` + `Suspense` for all 6 pages and 4 modals, `TabSkeleton` fallback, `ErrorState` retry on load failure, memoized handlers passed down. ~224 lines, no business logic. |
| `useDialog` focus trap (rewrite) | Escape-to-close, Tab trap (wraps first/last), body scroll lock, focus moved into dialog on open, focus restored to the trigger on close. `ModalShell`, `AiAnalystDrawer`, and `Header` dropdown all now share it. |
| `useCopyToClipboard` (new) | One clipboard path with transient check feedback and timer cleanup. Replaced 4 duplicated inline implementations (`LogViewer`, `PayloadInspector`, `AiAnalystDrawer`, `JwtAuthModal`) via the new `CopyButton`. |
| `api.ts` hardening | Added typed `ApiError` with `kind: 'validation' \| 'storage' \| 'network' \| 'unknown'`; `ingestLogFile` throws `validation` errors; extracted module-level `recalculateIpProfiles()` shared by ingest and live-simulation paths (removes fragile `this.*` call). |
| Page refactors | `DashboardOverview`: `MetricCard` KPI row, single-pass metrics `useMemo`, memoized row components, accessible clickable IP rows (`role="button"`, Enter/Space). `LogViewer`: `SearchInput`/`FilterSelect`/`CopyButton`, memoized `LogRow`, `scope="col"` headers. `IpIntelligence`: `SearchInput`/`FilterSelect`, memoized `IpCard`, skeleton loading grid. `AlertRules`: search/status via primitives, create-form validation, `aria-pressed` toggles. `AttackReplay`: visible error banner (`role="alert"`), preset-buttons data-driven, input labels. |
| Modal refactors | `PayloadInspector`, `LogIngestionModal`, `JwtAuthModal`, `AiAnalystDrawer` all on `ModalHeader` + tokens; copy logic delegated to `CopyButton`; `JwtAuthModal` role cards data-driven. |
| Dead code removal | Removed 4 dead decoder exports, `DecodedPayloadLayer` type, 3 dead exporter exports; removed unused `motion` dependency (`npm uninstall motion`). |
| Design tokens | `@theme` in `index.css`: `--color-bg/-surface/-surface-2/-surface-3/-edge/-edge-soft`. All hardcoded panel hexes replaced (`bg-surface`, `bg-surface-2`, `bg-surface-3`, `bg-bg`), `Card` and `Panel` standardized on `bg-surface`. |
| Lazy exporter | `exporter` module now loads only on export action (moved from static to dynamic import), producing its own `assets/exporter-*.js` chunk. |

## 3. Performance Optimizations

- **Full route-level code splitting:** every page, modal, and drawer is `React.lazy`; Recharts (the 421 kB `DashboardOverview` chunk) loads only when the dashboard tab is first opened. Main entry is 283 kB (88 kB gzip) down from a single 792 kB bundle.
- **Memoized cross-view data:** `useSentinelWatchData` handlers are stable `useCallback`s, so `Header` (memoized) and page components skip re-renders unless their data actually changes.
- **Memoized page internals:** `LogRow` and `IpCard` wrapped in `React.memo`; dashboard aggregates computed in a single pass over the dataset with `useMemo` instead of repeated `.filter()`/`.reduce()` chains.
- **Debounced filters** (300 ms) prevent per-keystroke data reloads; client-side pagination caps DOM rows (20 log rows, 12 IP cards).
- **Lazy export pipeline:** Markdown/PDF report generation code is not loaded until the user triggers an export.
- **No stray runtime work:** shared color maps, no inline `this.*` recursion, `.tabular-nums` prevents layout shift on live-updating KPIs.

## 4. Accessibility Improvements

- **Dialog contract:** `useDialog` now traps Tab focus, closes on Escape, locks body scroll, moves focus in, and restores it on close — applied via `ModalShell` to every modal and the AI drawer.
- **Form labeling:** real `<label htmlFor>`/`id` pairing via `SearchInput` (sr-only label default) and `FilterSelect`; all textareas and method/URI inputs labeled; close buttons carry `aria-label`.
- **Semantics:** `role="dialog" aria-modal` with `aria-labelledby`; `role="tablist"/"tab"` + `aria-selected` on decoder/ingestion/tab bars; `role="menu"/"menuitem"` + `aria-haspopup`/`aria-expanded` on the export dropdown; `aria-current="page"` nav; `scope="col"` headers and sr-only captions on all tables.
- **Live regions & alerts:** `aria-live="polite"` on match counts, replay verdict, AI analysis, toasts; `role="alert"` on error banners (ingestion, replay); `aria-busy` on in-flight replay submit.
- **Keyboard operability:** clickable IP rows and rule toggles support Enter/Space (`onKeyDown`) and are keyboard-reachable.
- **Reduced motion + focus rings:** `prefers-reduced-motion` globally disables animation; `:focus-visible` outlines are global.

## 5. UI Consistency Improvements

- **Single design-token surface model:** `bg-surface` (panel), `bg-surface-2` (input), `bg-surface-3` (header/footer), `bg-bg` (deep inset) replace 20+ hardcoded hexes; `Card`/`Panel` centralize the rounded dark-surface shell.
- **One search input and one filter select** for every list page (logs, IPs, alerts, rules) — identical styling, labels, and focus behavior.
- **One KPI card** (`MetricCard`) with built-in skeleton loading used by all four dashboard metrics; one `ModalHeader` for all dialogs; one `CopyButton` everywhere.
- **Consistent error/empty/loading grammar:** every data region renders `Skeleton` → `EmptyState` → content, and top-level failures surface `ErrorState` with retry.
- **Consistent option lists:** category/severity/action/date-range/status option arrays extracted to module constants shared within each page.

## 6. Remaining Technical Debt

1. **Live backend wiring:** `api.ts` is still localStorage-backed with a Gemini/ip-enrich Express proxy. Swap to the Spring Boot `/api/v1/...` endpoints behind JWT when deployed; keep the current API surface compatible.
2. **Recharts chunk:** the 421 kB `DashboardOverview` chunk (Recharts) is lazy but not split per-chart; consider `manualChunks` for the Recharts vendor or a lighter charting alternative if the dashboard's load weight matters.
3. **No automated tests:** `usePagination` clamping, the SQL-console aggregations, and `classifier`/`decoder` would benefit from Vitest unit tests (frontend has no test runner configured).
4. **Row virtualization:** client-side slice pagination is fine to ~10k events; beyond that the log table needs windowing.
5. **ARIA tab semantics:** several `role="tab"` groups are standalone buttons without `aria-controls`/`id` linkage; wiring a full tablist ARIA pattern would tighten the implementation.
6. **`FilterState['ipFilter']`** is set but not consumed by filtering logic — either wire it to the search field or remove it.
7. **RBAC is UI-only:** role switching changes displayed token/labels but doesn't gate actions; real enforcement must come from the Spring Security filter chain.

## 7. Overall Frontend Quality Score

**8.5 / 10**

Strong production baseline: type-clean build, fully code-split, accessible dialogs and forms, consistent design tokens, centralized data flow with stable callbacks, honest loading/empty/error states, and dead code removed. Docked for: no automated tests, backend wiring still stubbed (localStorage), the oversized lazy Recharts chunk, and a few unpolished ARIA tablist details.
