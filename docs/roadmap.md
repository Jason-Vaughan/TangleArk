---
scope: tangleark
status: approved by operator 2026-11-24 (Checkpoint A)
created: 2026-11-24
---

# TangleArk — portable architecture and roadmap

*Preserving human knowledge. Independent of the internet.*

TangleArk is a standalone, MIT-licensed, local-first knowledge preservation and retrieval platform.
This document is the Wave 0 deliverable: product constraints, portable architecture, capacity
model, technology choices, and roadmap. Private deployment inventory, addresses, ports, firewall
rules, hardware identities, and runbooks belong in deployment operations outside this repository.

**Product decisions:**
- Storage locations and budgets are deployment configuration; no host disk or mount is hard-coded.
- **Retrieval before vectorization** (spec addendum): ZIM files stay the authoritative store;
  no full-corpus embedding by default; RAG must work without a persistent vector DB.
- **English-only initial library** (operator direction, 2026-11-30): other languages are not
  offered in W1. TangleArk remains pack-oriented so future non-Wikipedia libraries can be added.

---

## What ships in v0.2.1

The original waves below describe design goals. Use the [release history](../CHANGELOG.md)
and [Linux setup instructions](../README.md#turnkey-linux-setup) for the released product.
Start from the exact release tag on Linux with a working systemd user manager. Setup installs
a demonstration library. Full Wikipedia requires a separate download. The v0.1.2 updater
cannot install v0.2.x safely. Migration and rollback still need independent verification.

| Goal | Available today | Evidence still required |
|---|---|---|
| Wikipedia offline | Reader, local browse and search, snapshot date, Settings and Help | Verify the prior article and search from another device after disconnection and reboot. Document network modes and the offline walkthrough. |
| Offline Library | Switch libraries, browse categories, check editions, import matching files and undo removal | Measure storage with staging and rollback space, and verify a small real install and removal without changing Wikipedia. |
| Local controls | Caddy reaches the manager over a Unix socket. Anyone who reaches Settings can manage libraries. | Prove a second device can read only after opt-in and cannot use management controls. Verify revocation before relying on this separation. |

Keep the current installation on a trusted network. The historical password requirement
does not describe the shipped Settings flow. Onboarding depends on both
installer checks and the access boundary. Release acceptance remains open until
those checks and independent offline recovery runs are recorded.

The development version distinguishes configuration from startup and guides the
first search after startup. The demo search uses `copper-orchid`. This walkthrough
does not establish clean-host, offline reboot or migration acceptance.

## 1. Portable deployment requirements

- The archive/browser path must work without an inference service or external network.
- Storage roots and budgets are configurable, with space checked before every acquisition.
- Optional retrieval may use any OpenAI-compatible endpoint; no specific model host is required.
- Independent backup storage, power-loss tolerance, and reliable client connectivity are
  deployment-provided resilience concerns and are reported honestly when absent.
- Host monitoring and alert delivery are integration points, not product-global assumptions.

## 2. Target architecture

The chat, retrieval and authenticated admin routes in this diagram are proposals. The
current reader works without them. See the release table above for current access limits.

Eight layers from the spec, collapsed into **five deployable components**. The archive path
(1–2) has **zero dependency** on anything AI: if every AI component is down, browsing and
full-text search still work. That is the Archive-Only mode, by construction.

```
                    ┌──────────── approved client boundary ────────┐
 browser ──▶ tangleark-gateway (Caddy) ──┬─▶ /        kiwix-serve  (archive, read-only)
                                         ├─▶ /ask     tangleark-chat (Open WebUI — evaluated)
                                         ├─▶ /api     tangleark-retriever (HTTP + MCP)
                                         └─▶ /admin   tangleark-admin (auth required)

 tangleark-retriever ──▶ kiwix-serve /search  (native ZIM full-text, per language)
                     ──▶ libzim            (article/section fetch by path)
                     ──▶ embed + rerank    (LiteLLM → Ollama; reranker sidecar)
                     ──▶ cache.sqlite      (content-hash-keyed embeddings + hot articles)
 tangleark-chat ─────▶ OpenAI-compatible endpoint + retriever as a tool
 tangleark-updater (scheduler) ──▶ staging ─verify─▶ promote ─▶ library.xml swap
 tangleark-backup  (scheduler) ──▶ independently verified backup target
```

| Layer (spec §3) | Component | Notes |
|---|---|---|
| 1 Archive | `<archive-root>/<collection>/<version>/*.zim` + manifest | Original ZIMs, immutable (read-only bind mounts), SHA-256 recorded at acquisition |
| 2 Browse/search | **kiwix-serve** (official image/binary, pinned) | Native full-text, images, links, concurrent users, mobile-friendly. W1 serves English Wikipedia only |
| 3 Extraction | inside retriever, **on demand** | python-libzim reads the entry, strips nav/boilerplate, splits by section; no bulk extraction store |
| 4 Index/retrieval | **tangleark-retriever** | Tier 1 = kiwix FTS; rerank candidates at query time; persistent cache grows with use; optional vector tiers off by default |
| 5 Inference | OpenAI-compatible endpoint | Keeps TangleArk hardware-agnostic across servers, laptops, and low-power hosts |
| 6 Research UI | Open WebUI **(evaluate first)** + MCP server | Retriever exposed as tools; strict-grounded mode lives in the retriever's response contract |
| 7 Acquisition/update | **tangleark-updater** | Registry-driven; staging → verify → validate → promote → keep previous |
| 8 Ops | health endpoint, admin dashboard, backup, offline test | Can integrate with an operator-provided alert path |

**Retrieval pipeline (MVP, no vector DB):**
1. Query (English in W1) → LLM query expansion into 2–4 keyword queries.
2. kiwix-serve `/search?format=xml` per relevant collection → top-N titles.
3. libzim fetch → section split → candidate passages.
4. Rerank passages (embedding cosine first; cross-encoder reranker if benchmarks justify).
5. Assemble context with citation records: collection, ZIM version/date, article path, section,
   local URL. The LLM answers only from those; insufficient evidence is a stated outcome.
6. Cache passage embeddings keyed by `(zim content hash, path, section)`. Because keys are
   content hashes, a new ZIM release re-embeds only changed passages.

**Security posture:** archives are untrusted input. Caddy is the read-only archive entry and reaches
the manager through a local Unix socket with strict Host and exact-origin CSRF enforcement. The
trusted shell, Libraries drawer, Settings, and manager API share the app origin; Kiwix/ZIM article
content uses a distinct origin with no mutation CORS access. Controls are immediately usable
without a user credential or unlock flow.
Retrieved text is passed to the LLM as quoted data, never as instructions; the retriever has no
side-effecting tools. Containers run as non-root with read-only archive mounts. V1 has no built-in
public tunnel: archive serving is loopback by default and setup permits LAN binding only through its
explicit validation gates. Optional remote sharing outside the v1 core is deferred to
future roadmap work after the archive MVP.

## 3. Technology selection (proposed; W2 benchmarks confirm or reverse)

| Need | Choice | Why / alternatives |
|---|---|---|
| Archive server | **kiwix-serve 3.8.2** | Only mature ZIM server; static binary or official `ghcr.io/kiwix/kiwix-serve`. Ubuntu's own package (3.5.0) is stale — use the official build |
| ZIM tooling | **zim-tools 3.8.0** (`zimcheck`), **python-libzim 4.1.0** | Validation + programmatic section access |
| Front door | **Caddy** (container) | Simple config and path routing; nginx is a viable alternative if it preserves the same security boundaries |
| Retriever | **Python service, small** (FastAPI-class) | Glue over kiwix search + libzim + LiteLLM. Evaluate **`cameronrye/openzim-mcp`** (MIT, libzim-based, has search/section tools) as the MCP layer before writing our own |
| Embeddings | **Evaluate a small multilingual embedding model** | Select only through W2 benchmarks; no model or accelerator is assumed by the product |
| Reranker | **Qwen3-Reranker-0.6B/4B** via a llama.cpp/TEI sidecar — *only if it beats embedding-cosine rerank* | Ollama cannot serve rerankers |
| Cache | **SQLite** (+FTS5 if useful) | Single file, no daemon, trivially backed up; satisfies "no persistent vector DB" |
| Optional vector tier | **Qdrant** (off by default) | Only for collections where benchmarks show a gain. pgvector is the reuse alternative (Postgres already present) |
| Chat UI | **Open WebUI 0.13.4 — evaluate** | Offline mode, telemetry off, works with LiteLLM, supports tools/MCP. Licence has a branding clause (fine for this use; noted). Fallback: thin custom UI |
| Backup | **rsync** (archives) + **restic** (config, cache) to independent storage | ZIMs are immutable, so rsync is close to optimal; the target must be a distinct verified failure domain |
| Maps | **PMTiles + MapLibre** (static, offline) | No tile server process; regional extract sized before download |

## 4. Capacity model

Capacity is derived from the enabled registry entries at deployment time, never from a named host
or a fixed disk tier. Before acquisition, the configured budget must cover:

`installed snapshots + incoming archive + staging/promotion copy + retained rollback snapshots + bounded metadata/cache reserve`

The updater checks that budget before transfer and again before promotion. Optional collections
remain disabled until their current published size and retention policy fit. Model storage is
outside the archive budget and must be sized independently. A backup counts as resilient only when
its target is an independently verified failure domain; otherwise status remains `single_copy`.

## 5. Collection registry & acquisition manifest

A `collections.yaml` registry in the TangleArk repo: one entry per collection with name,
description, source URL pattern, licence, language, sizes (download / extracted / index),
update frequency, emergency usefulness, priority, `enabled`. The updater, dashboard and
retriever read it; adding a collection is a data change, not a code change.

**Licence flags found in research (must be honoured):**
- **American Red Cross first-aid manual:** all rights reserved → **excluded**.
- **Hesperian (*Where There Is No Doctor/Dentist*):** free chapter PDFs, but digital
  distribution needs permission → personal/offline-household use only, or email
  permissions@hesperian.org before redistributing it. **Operator decision.**
- **WHO publications:** CC BY-NC-SA 3.0 IGO — fine for non-commercial offline use.
- **CDC, FEMA/Ready.gov:** US public domain (Ready.gov available as ZIM in en + es).

## 6. Roadmap

The release sequence starts with first use and recovery (v0.3), then catalog and import
(v0.4), offline readiness (v0.5), optional local answers (v0.6) and launch verification
(v1.0). The original engineering waves below span multiple releases.

The v0.3 setup command previews disk needs and permissions before consent.
The work in progress checks saved download origins and the installed demo before
reuse. Recovery tests check active versions after simulated interruptions and rollback. The reader
policy now models opt-in and revocation in memory. Enabling LAN reading still requires
a separate read-only listener, local-only management and verification on a second device.

| Wave | Delivers | Exit test |
|---|---|---|
| **W0** (this doc) | Assessment, architecture, storage, tech, roadmap | Operator approval |
| **W1 — Archive MVP** | Public product repo and releases; registry schema; storage budget; resumable fetch + SHA-256 + `zimcheck`; Kiwix + Caddy; **English Wikipedia**; persistent multi-library browser; Linux setup; separate credential-free library manager; loopback-by-default and explicitly gated LAN serving; backup job | Clean-host fixture install plus browse/search with configured external routes denied |
| **W2 — Retrieval MVP** | Retriever API + MCP (reuse openzim-mcp if it fits); citations contract; English eval set with known answers; benchmark FTS vs FTS+rerank vs small vector subset | Measured retrieval quality on the eval set, not answer plausibility |
| **W3 — Research UI** | Open WebUI evaluation + integration (or thin custom UI); strict-grounded mode; safety-critical answer framing | Offline Q&A with valid local citations |
| **W4 — Collections** | Medical/emergency + technical sets via the registry | Each collection browsable, searchable, retrievable |
| **W5 — Updates** | Scheduled check → stage → verify → validate → promote → retain previous → rollback → report; delta-aware source support when publishers provide it | Simulated update + forced rollback both pass |
| **W6 — Ops & resilience** | Expand the manager into the operations dashboard; Full/Low-Power/Archive-Only/Recovery modes; pluggable alerts; offline readiness; portable recovery media; secondary-node evaluation | Full controlled offline test and restore from independent backup storage pass |

**W1 is the MVP**: a household can read and search all of English Wikipedia with the
internet unplugged. Everything after makes it smarter; nothing after is needed for it to work.

## 7. What I would do differently from the spec

- **Cut full-corpus vectorization from scope entirely**, not just default-off. The addendum
  already points here; the benchmark in W2 decides whether any collection earns a vector tier.
- **Keep privileged controls narrow.** The W1 manager may install verified registry collections,
  activate or roll back verified snapshots, take them offline, and move them to recoverable trash.
  Broader model, host, and arbitrary-source administration remains deferred until after W5.
- **Keep large optional collections disabled** unless a documented need, current size measurement,
  licence review, and configured capacity budget justify them.
- **Prioritize deployment resilience before optional software:** reliable connectivity, power-loss
  tolerance, and an independent tested backup provide more value than later AI features.

## 8. Risks & open items

| Risk | Impact | Mitigation |
|---|---|---|
| Unreliable client path | Approved clients cannot reach the archive during an outage | Deployment acceptance tests the intended client boundary without recording private topology here |
| Abrupt power loss | Interrupted writes during acquisition or promotion | Atomic promotion and recovery are required; deployment owners provide appropriate power-loss tolerance |
| No independent backup | Single failure domain for archives and configuration | Report `single_copy` until a verified restore from an independent target succeeds |
| Archive capacity contention | Acquisition or optional model growth exhausts storage | Enforce separate configurable budgets and refuse acquisition without staging and retention headroom |
| Unintended network exposure | Management or future inference becomes reachable outside its approved boundary | Archive listener requires explicit binding; management has no TCP listener and stays behind the app-origin proxy; deployment policy is tested against controlled sinks |
| Hostile ZIM content | Archive JavaScript or text attempts to cross trust boundaries | Isolate archive content from privileged origins; checksums are integrity only; future RAG treats corpus text as data, never instructions |
| Workload contention | Search or future indexing becomes slow under concurrent load | Measure resource use and make heavy jobs schedulable and limitable without assuming one init system |
| Ollama has no rerank API | Reranker needs another server | Embedding-cosine rerank first; sidecar only if benchmarks justify |
| Licensing (Hesperian, Red Cross) | Redistribution violations | Registry carries a licence field; Red Cross excluded; Hesperian is an operator decision |

**Open assumptions** (vetoable):
- `[ASSUMPTION: TangleArk may serve plain HTTP on an explicitly approved local network; optional remote transport remains outside v1 core | MED | user can override]`
- `[ASSUMPTION: Settings stays credential-free on the trusted app origin, archive content stays on a distinct hostile origin, and explicit publication gates plus exact-origin mutation checks remain enforced | MED | user can override]`
- `[ASSUMPTION: Open WebUI's branding-clause licence is acceptable | LOW | user can override]`
- `[ASSUMPTION: Deployment listeners are allocated and conflict-checked by the deployment owner before use | LOW]`
- `[ASSUMPTION: English Wikipedia maxi (with images), not nopic, is the initial pack | LOW]`

**Requirements confidence: Medium.** Phase 1 is fully specified and measured. The open
questions are W2+ (which retrieval approach wins), answered by W2's benchmarks.
