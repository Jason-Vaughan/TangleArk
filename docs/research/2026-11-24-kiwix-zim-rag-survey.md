# Offline Knowledge Server — Kiwix + RAG research (fetched 2026-11-23/24 UTC)

All figures were fetched live unless marked **UNVERIFIED**. Directory-listing sizes are the
listing's human-readable figure (nginx `-h`, binary units, i.e. "119G" = GiB); exact bytes are
given where a HEAD/`Content-Length` was taken.

Listing sources (abbreviated below):
- **[WP]** https://download.kiwix.org/zim/wikipedia/ (301 → lb.download.kiwix.org)
- **[WM]** https://dumps.wikimedia.org/kiwix/zim/wikipedia/ (mirror, byte-exact sizes)
- **[WT] [WB] [WV] [WY] [WS] [GU] [SE] [OT] [IF] [DD] [ZI] [PH] [TE] [VI] [LT]** = `https://download.kiwix.org/zim/{wiktionary,wikibooks,wikiversity,wikivoyage,wikisource,gutenberg,stack_exchange,other,ifixit,devdocs,zimit,phet,ted,videos,libretexts}/`

---

## 1. Kiwix software

| Component | Latest | Released | Source |
|---|---|---|---|
| kiwix-tools (kiwix-serve, kiwix-manage, kiwix-search) | **3.8.2** | 2026-03-02 | https://github.com/kiwix/kiwix-tools/releases/latest |
| libkiwix | 14.2.1 | 2026-05-11 | https://github.com/kiwix/libkiwix/releases/latest |
| libzim | 9.8.2 | 2026-08-13 | https://github.com/openzim/libzim/releases/latest |
| zim-tools (zimcheck, zimdump, …) | 3.8.0 | 2026-08-13 | https://github.com/openzim/zim-tools/releases/latest |
| python-libzim (PyPI `libzim`) | 4.1.0 | 2026-11-05 | https://pypi.org/pypi/libzim/json ; https://github.com/openzim/python-libzim/releases/latest |

python-libzim 4.1.0 adds `Archive.iter_efficient()/iter_by_path()/iter_by_title()` — whole-archive iteration without `get_entry_by_id()`, directly useful for a RAG chunking pass (release notes, same URL).

**Install routes (Linux x86_64):**
- Static musl binaries: `kiwix-tools_linux-x86_64-musl-3.8.2.tar.gz` (19M, 2026-03-02) — https://download.kiwix.org/release/kiwix-tools/ ; `zim-tools_linux-x86_64-musl-3.8.0.tar.gz` (71M, 2026-08-13) — https://download.openzim.org/release/zim-tools/ . `.md5` alongside each.
- Ubuntu archive is behind: noble ships **3.5.0**, plucky/questing/resolute **3.7.0** — https://api.launchpad.net/1.0/ubuntu/+archive/primary (getPublishedSources, kiwix-tools).
- Official Kiwix PPA (`~kiwixteam/release`) has **3.8.2~noble** — https://api.launchpad.net/1.0/~kiwixteam/+archive/ubuntu/release
- Docker: `ghcr.io/kiwix/kiwix-serve` (args = ZIM files or `'*.zim'`, `/data` volume, `PORT` env) and `ghcr.io/kiwix/kiwix-tools`, multi-arch, built from official binaries — https://github.com/kiwix/kiwix-tools/tree/main/docker . Image tag list not readable without a packages token (**UNVERIFIED** latest tag).

**kiwix-serve capabilities** (https://github.com/kiwix/kiwix-tools/blob/main/docs/kiwix-serve.rst):
- Multi-ZIM: `kiwix-serve --library library.xml` (several libraries `;`-separated) or ZIM files/dirs as args. Library maintained with `kiwix-manage library.xml add foo.zim`.
- `-M/--monitorLibrary` reloads library on change; `SIGHUP` forces reload regardless.
- `-t/--threads` 1–256 (default 4); `-s/--searchLimit` max ZIMs in one multi-ZIM full-text search (default unlimited); `-r/--urlRootLocation` URL prefix; `-i/--address` IP or `all|ipv4|ipv6` (default all interfaces!); `-p` port (default 80); `-b/--blockexternal`; `-z/--nodatealiases` (stable `wikipedia_en_all` URL across updates); `-L/--ipConnectionLimit`; `-c/--customIndex`; `--catalogOnly`.
- Full-text search: `/search?pattern=…&books.name=…` (repeatable) or `books.filter.lang=…`, `format=xml` for machine output, geo params. **Constraint: all ZIMs in one multi-ZIM search must be the same language** — en and es Wikipedia must be searched separately.
- Public (stable) API = OPDS `/catalog/v2`, `/raw/<zim>/content/<path>`, `/search`. Everything else is private/unstable.

**Security:** content responses carry a CSP (libkiwix `src/server/internalServer.cpp`): `default-src 'self' data: blob: about: 'unsafe-inline' 'unsafe-eval'; sandbox allow-scripts allow-same-origin allow-modals allow-popups allow-popups-to-escape-sandbox …` plus `Referrer-Policy: no-referrer`; **not applied to PDF entries** — https://github.com/kiwix/libkiwix/blob/main/src/server/internalServer.cpp . Net: blocks off-origin fetches, but ZIM JS runs same-origin with the server (can call its APIs). No auth/TLS in kiwix-serve; bind to loopback or an explicitly approved private interface and front it with a proxy. Historic upstream report: [kiwix/libkiwix issue 1208](https://github.com/kiwix/libkiwix/issues/1208), closed.

---

## 2. ZIM catalog (current latest per family)

### Wikipedia — Phase 1 core

| File | Listing date | Size (listing) | Exact bytes | Source |
|---|---|---|---|---|
| **wikipedia_en_all_maxi_2026-08.zim** | 2026-09-08 | **119G** | 127,418,087,648 | [WP] [WM] |
| wikipedia_en_all_nopic_2026-06.zim | 2026-06-26 | 49G | 52,690,706,555 | [WP] HEAD |
| wikipedia_en_all_mini_2026-09.zim | 2026-09-17 | 13G | 14,386,799,064 | [WP] HEAD |
| **wikipedia_es_all_maxi_2026-10.zim** | 2026-10-12 | **34G** | 36,516,617,102 | [WP] [WM] |
| wikipedia_es_all_nopic_2026-10.zim | 2026-10-13 | 12G | 13,298,215,428 | [WP] HEAD |
| wikipedia_es_all_mini_2026-10.zim | 2026-10-15 | 3.8G | — | [WP] |

**en + es maxi = ~164 GB decimal (~153 GiB).** Previous retained builds: en maxi 2026-02 (2026-02-26, 123,980,647,016 B); es maxi 2026-05 (2026-05-29, 40,766,243,832 B — the newer es build is ~4 GB *smaller*) [WM].

**Cadence:** only two en-maxi builds are retained (2026-02 → 2026-08, ~6 months apart) [WM]. A Kiwix-blog search snippet cites an Aug-2025 en build at 111 GB maxi / 43 GB nopic (https://kiwix.org/en/?p=18036 — **UNVERIFIED**, snippet only). Plan for roughly semiannual en-maxi refreshes; es refreshed more often (2026-05, 2026-10).

### Sister projects

| Family | Latest file | Date | Size | Src |
|---|---|---|---|---|
| Wiktionary en | wiktionary_en_all_nopic_2026-11 (**no maxi published**) | 2026-11-09 | 14G | [WT] |
| Wiktionary es | wiktionary_es_all_nopic_2026-09 / wiktionary_es_all_2025-03 | 2026-09-21 / 2025-03-03 | 625M / 951M | [WT] |
| Wikibooks en | maxi_2026-10 / nopic_2026-10 | 2026-10-30 / 10-25 | 4.4G / 3.3G | [WB] |
| Wikibooks es | maxi_2026-10 / nopic_2026-10 | 2026-10-30 / 10-25 | 268M / 89M | [WB] |
| Wikiversity en | maxi_2026-11 / nopic_2026-11 | 2026-11-02 | 2.0G / 1.5G | [WV] |
| Wikiversity es | maxi_2026-10 / nopic | 2026-10-16 | 39M / 15M | [WV] |
| Wikivoyage en | maxi_2026-09 / nopic | 2026-09-18 | 1.0G / 260M | [WY] |
| Wikivoyage es | maxi_2026-09 / nopic | 2026-09-18 | 133M / 41M | [WY] |
| Wikisource en | maxi_2026-09 / nopic | 2026-09-22 | 8.0G / 3.6G | [WS] |
| Wikisource es | maxi_2026-10 / nopic | 2026-10-13 | 488M / 381M | [WS] |
| Gutenberg en | gutenberg_en_all_2025-11 | 2025-11-26 | 206G | [GU] |
| Gutenberg es | gutenberg_es_all_2026-01 | 2026-01-05 | 1.7G | [GU] |
| Gutenberg mul | gutenberg_mul_all_2025-11 | 2025-11-29 | 236G | [GU] |

### Medicine / preparedness

| File | Date | Size | Src |
|---|---|---|---|
| wikipedia_en_medicine_maxi_2026-10 / nopic / mini | 2026-10-10/12 | 1.7G / 1.0G / 166M | [WP] |
| wikipedia_es_medicine_maxi_2026-10 / nopic | 2026-10-15 | 447M / 163M | [WP] |
| mdwiki_en_all_maxi_2025-11 / mdwiki_en_all_2025-11 | 2025-11-13/14 | 2.1G / 10G | [OT] |
| (no mdwiki_es found; WikEM **not present** on the mirror) | — | — | [OT] |
| medlineplus.gov_en_all_2025-01 / _es_all_2024-12 | 2025-01-04 / 2024-12-26 | 1.8G / 1.6G | [ZI] |
| wwwnc.cdc.gov_en_all_2024-11 (CDC travel health) | 2024-11-14 | 170M | [ZI] |
| ready.gov_en_all_2026-10 / ready.gov_es_all_2026-10 (FEMA) | 2026-10-15 | 1.9G / 1.9G | [ZI] |
| irp.fas.org_en_military-medicine_2026-10 | 2026-10-31 | 62M | [ZI] |
| armypubs_en_all_2024-12 | 2024-12-06 | 7.7G | [ZI] |
| nhs.uk_en_medicines_2025-12 | 2025-12-14 | 16M | [ZI] |
| zimgit-medicine_en_2024-08 / -water_en_2024-08 / -food-preparation_en_2025-04 / -post-disaster_en_2024-05 / -knots_en_2024-08 | — | 67M / 20M / 93M / 615M / 27M | [OT] |
| quickguidesformedicine_en_all_2026-06 | 2026-06-29 | 503M | [VI] |
| ted_mul_medicine / _water / _natural-disaster / _food (2026-09) | 2026-09-18 | 3.4G / 832M / 683M / 2.2G | [TE] |
| Hesperian "Where There Is No Doctor" as ZIM | not found in any listing | — | — |

### Practical / technical / education

| File | Date | Size | Src |
|---|---|---|---|
| ifixit_en_all_2025-12 / ifixit_es_all_2026-03 | 2025-12-23 / 2026-03-08 | 3.3G / 3.4G | [IF] |
| archlinux_en_all_maxi_2026-10 | 2026-10-22 | 37M | [OT] |
| appropedia_en_all_maxi_2026-02 | 2026-02-26 | 555M | [OT] |
| energypedia_en_all_maxi / nopic 2026-06 | 2026-06-20 | 763M / 689M | [OT] |
| openstreetmap-wiki_en_all_maxi_2026-07 | 2026-07-21 | 1.2G | [OT] |
| gardenology.org_en_all_2026-09 | 2026-09-11 | 107M | [OT] |
| solar.lowtechmagazine.com_mul_all_2025-01 | 2025-01-02 | 668M | [ZI] |
| devdocs_en_python_2026-10 / devdocs_en_man_2026-10 | 2026-10-31 / 10-01 | 4.6M / 28M | [DD] |
| docs.python.org_en_all_2026-11 | 2026-11-18 | 3.6G | [ZI] |
| libretexts.org_en_{med,bio,chem,phys,math,eng,human,…} | 2025-01 – 2026-07 | 1.1G, 2.1G, 2.0G, 534M, 792M, 647M, 4.1G | [LT] |
| phet_en_all_2026-11 / phet_es_all_2026-11 | 2026-11-23 | 110M / 106M | [PH] |
| khanacademy_en_all_2023-03 / _es_all_2023-03 (stale) | 2023-03/04 | 168G / 150G | [OT] |
| OpenStax | not found | — | — |

### Stack Exchange [SE] (all `_en_all_`)

| Site | Date | Size | | Site | Date | Size |
|---|---|---|---|---|---|---|
| superuser.com | 2026-10 | 3.7G | | electronics | 2026-10 | 4.0G |
| serverfault.com | 2026-10 | 1.5G | | diy | 2026-10 | 1.9G |
| askubuntu.com | 2026-10 | 2.6G | | gardening | 2026-10 | 890M |
| unix | 2026-10 | 1.2G | | cooking | 2026-10 | 227M |
| ham (amateur radio) | 2026-10 | 74M | | sustainability | 2026-10 | 26M |
| outdoors | 2026-10 | 135M | | physics | 2026-10 | 1.7G |
| chemistry | 2026-10 | 401M | | math | 2026-08 | 6.9G |
| medicalsciences | 2026-10 | 58M | | mechanics | 2026-10 | 326M |
| security | 2026-10 | 419M | | raspberrypi | 2026-10 | 285M |
| bicycles | 2026-10 | 476M | | | | |

### Integrity / distribution
Each ZIM has sibling `.sha256`, `.md5`, `.meta4` (metalink, mirror list + chunk hashes), `.torrent`, `.magnet` — all returned 200 for `wikipedia_en_all_maxi_2026-08.zim` (sha256 `34162d18…5854aa6`). The ZIM URL itself 302s to a mirror (here dumps.wikimedia.org). Source: `https://download.kiwix.org/zim/wikipedia/wikipedia_en_all_maxi_2026-08.zim.{sha256,md5,meta4,torrent,magnet}`. Use `aria2c` on the `.meta4`/torrent, then verify sha256 and `zimcheck`.

---

## 3. Medical / emergency sources outside Kiwix

| Source | License / status | Bulk route | Source |
|---|---|---|---|
| Hesperian *Where There Is No Doctor* (2025 printing) | Open Copyright Policy: copy/adapt **non-commercially** with credit; **permission required for "any digital format"**, commercial use, >100 prints, or orgs >$1M budget | Free per-chapter PDFs on hesperian.org (`/wp-content/uploads/pdf/en_wtnd_2025/en_wtnd_2025_*.pdf`); Spanish *Donde no hay doctor* exists | https://hesperian.org/wp-content/uploads/pdf/en_wtnd_2025/en_wtnd_2025_fm.pdf |
| Hesperian *Where There Is No Dentist* | Same policy (same publisher) | Chapter PDFs `en_dent_2024_*.pdf` | https://hesperian.org/wp-content/uploads/pdf/en_dent_2024/en_dent_2024_fm.pdf (via search) |
| WHO IRIS | WHO publications since 2016-11-12 under **CC BY-NC-SA 3.0 IGO** | **OAI-PMH live** at `https://iris.who.int/server/oai/request` (Identify verified 200) + DSpace REST `/server/api` | https://www.who.int/copyright (via search snippet); endpoint fetched directly |
| CDC | Mostly **public domain**; credit CDC, don't alter substantive content; logos excluded; some third-party items copyrighted | CDC Stacks repository (stacks.cdc.gov); Kiwix `wwwnc.cdc.gov` ZIM | https://cdc.gov/other/agencymaterials.html (via search) |
| FEMA / Ready.gov | US federal work, public domain (17 USC §105) — **UNVERIFIED** page-level confirmation | Kiwix `ready.gov_{en,es}_all_2026-10` ZIMs (1.9G each) | [ZI] |
| American Red Cross First Aid/CPR/AED manual | **© American National Red Cross, all rights reserved**; reproduction needs written permission → **not redistributable** | — | https://www.redcross.org/content/dam/redcross/uncategorized/6/CPro_PM_digital.pdf and search summary |

Personal offline use of Hesperian PDFs is within the policy's spirit; serving them to other users on the LAN is arguably "digital distribution" → email permissions@hesperian.org if more than personal.

---

## 4. Maps

| Item | Size | Date | Source |
|---|---|---|---|
| Geofabrik `north-america/us-latest.osm.pbf` | 12,285,543,252 B (~12.3 GB) | 2026-11-24 | https://download.geofabrik.de/north-america/us-latest.osm.pbf (HEAD) |
| Geofabrik `north-america/mexico-latest.osm.pbf` | 649,617,307 B (~650 MB) | 2026-11-23 | https://download.geofabrik.de/north-america/mexico-latest.osm.pbf |
| Geofabrik `north-america-latest.osm.pbf` | 19,565,874,951 B (~19.6 GB) | 2026-11-23 | https://download.geofabrik.de/north-america-latest.osm.pbf |
| **Protomaps planet PMTiles** `20261123.pmtiles` (z0–15, basemaps v4.15.2) | 139,721,338,415 B (~140 GB) | 2026-11-23 (daily) | https://build-metadata.protomaps.dev/builds.json |
| US Topo GeoPDFs (current) | 65,240 maps, **2.77 TB**, median 40.6 MB; 4.51 TB superseded not bulk-available (as of Apr 2022) | — | https://www.usgs.gov/faqs/can-i-get-usgs-pdf-topographic-maps-a-state-or-entire-country (search snippet; page 403 to fetch — **partially verified**) |

- Protomaps: daily builds at maps.protomaps.com/builds, ODbL, regional cut with `pmtiles extract <planet-url> out.pmtiles --bbox=… [--maxzoom=N]` ("each additional zoom level roughly doubles the size") — https://docs.protomaps.com/basemaps/downloads . go-pmtiles **v1.31.2** (2026-07-22) — https://github.com/protomaps/go-pmtiles/releases . Offline fonts/sprites: https://github.com/protomaps/basemaps-assets (self-host them). A US+MX extract size is **UNVERIFIED** (must be measured).
- Fully offline viewer options: static `.pmtiles` + MapLibre GL JS **v6.19.0** (2026-11-17, https://github.com/maplibre/maplibre-gl-js/releases) served by any HTTP server supporting Range requests; or **tileserver-gl v5.7.0** (2026-10-23, https://github.com/maptiler/tileserver-gl/releases) which serves MBTiles/PMTiles + styles + raster rendering.
- USGS bulk: CSV dump of all topo products with per-map URLs; staged products via USGS server / AWS; TNM Access API (same FAQ, search snippet).

---

## 5. RAG tooling

| Tool | Latest | Date | Notes | Source |
|---|---|---|---|---|
| Open WebUI | **v0.13.4** | 2026-11-17 | See below | https://github.com/open-webui/open-webui/releases/latest |
| Qdrant | v1.20.2 | 2026-11-16 | Apache-2.0; native sparse+dense hybrid | https://github.com/qdrant/qdrant/releases/latest |
| pgvector | v0.8.7 (tag) | 2026-10-01 | no GitHub "release" objects, tags only | https://github.com/pgvector/pgvector/tags |
| Tantivy | 0.26.1 | 2026-05-10 | Rust BM25 (Lucene-like) | https://github.com/quickwit-oss/tantivy/releases/latest |
| SQLite (FTS5) | 3.54.1 | — | FTS5 bm25() built in | https://www.sqlite.org/index.html |
| Ollama | v0.40.17 | 2026-11-10 | | https://github.com/ollama/ollama/releases/latest |

**Open WebUI** (source: `backend/open_webui/env.py`, `config.py`, `Dockerfile` on main):
- `OFFLINE_MODE=true` → sets `HF_HUB_OFFLINE=1`, disables version-update check and embedding/reranker/whisper model auto-download.
- Telemetry: Docker image already sets `SCARF_NO_ANALYTICS=true`, `DO_NOT_TRACK=true`, `ANONYMIZED_TELEMETRY=false`.
- Hybrid search: `ENABLE_RAG_HYBRID_SEARCH`, `RAG_HYBRID_BM25_WEIGHT` (default 0.5), `RAG_TOP_K_RERANKER`; reranking via `RAG_RERANKING_ENGINE`/`RAG_RERANKING_MODEL` (local sentence-transformers) or **`RAG_EXTERNAL_RERANKER_URL`** (external endpoint).
- Embeddings via `RAG_EMBEDDING_ENGINE` = ollama or openai with `RAG_OPENAI_API_BASE_URL` → works against LiteLLM's OpenAI-compatible endpoint (chat too).
- Vector DBs: chroma (default), pgvector, qdrant (+multitenancy), milvus, opensearch, elasticsearch, weaviate, mariadb-vector, oracle23ai, pinecone, s3vector, valkey, opengauss — `backend/open_webui/retrieval/vector/dbs/`.
- **License caveat:** custom "Open WebUI License" (BSD-3 + branding clause: no rebranding if >50 users/30 days without permission) — https://github.com/open-webui/open-webui/blob/main/LICENSE . Fine for this use.
- Caveat for this job: Open WebUI's Knowledge feature is upload-oriented; indexing ~7M Wikipedia articles through it is not its design point (judgement, not a fetched fact). A separate indexer writing into Qdrant/pgvector is more realistic.

**ZIM/Kiwix-specific RAG / MCP projects (GitHub, fetched via `gh search repos`):**

| Repo | ★ | Updated | Lang/License | What |
|---|---|---|---|---|
| **cameronrye/openzim-mcp** | 156 | 2026-11-23 (v3.5.1) | Python / MIT | Reads ZIM directly via libzim; 8 tools (`zim_search`, `zim_get_section`, `zim_links`, `zim_health`…), multi-archive search, reranking, path-traversal protection, on official MCP Registry; `uv tool install openzim-mcp` — https://github.com/cameronrye/openzim-mcp |
| gordonbrander/zim-mcp | 29 | 2026-11-22 | Rust / GPL-3.0 | "Local Wikipedia for your local agent" over ZIM — https://github.com/gordonbrander/zim-mcp |
| ThinkInAI-Hackathon/zim-mcp-server | 22 | 2026-09-26 | — | ZIM MCP |
| OscillateLabsLLC/kiwix-mcp, mtgibbs/kiwix-mcp, roanpy/kiwix-mcp | 10/2/1 | 2026 | — | MCP over a running kiwix-serve HTTP API |
| LaserLloyd/InfoForge | 1 | 2026-11-01 | — | Kiwix-backed cite-or-refuse Wikipedia RAG CLI |
| macromeer/offline-wikipedia-rag; cycleuser/zim-rag | 5 / 0 | 2026 | — | Small ZIM+Ollama RAG demos |

No official Kiwix/openZIM MCP server exists (`gh search repos mcp --owner kiwix --owner openzim` returned nothing).

---

## 6. Embedding + reranker models (en+es)

Ollama tags/sizes/context from `https://ollama.com/library/<name>/tags`; licenses/params from `https://huggingface.co/api/models/<repo>`; dims/context/scores from each HF model card README.

| Model | Params | Dims | Max ctx (card) | Ollama tag (size, Ollama ctx) | License | Published scores |
|---|---|---|---|---|---|---|
| **Qwen3-Embedding-8B** | 7.57B | up to 4096 (MRL 32–4096) | 32K | `qwen3-embedding:8b` = latest (4.7GB q4_K_M; q8_0 8.0GB; fp16 15GB; 40K) | Apache-2.0 | MMTEB mean(task) 70.58, **retrieval 70.88** |
| Qwen3-Embedding-4B | 4B | 2560 | 32K | `qwen3-embedding:4b` (2.5GB) | Apache-2.0 | MMTEB 69.45, retrieval 69.60 |
| Qwen3-Embedding-0.6B | 0.6B | 1024 | 32K | `qwen3-embedding:0.6b` (639MB q8_0; 32K) | Apache-2.0 | MMTEB 64.33, retrieval 64.64 |
| bge-m3 | 568M | 1024 (+sparse +ColBERT) | 8192 | `bge-m3:567m` (1.2GB fp16, 8K) | MIT | MMTEB retrieval 54.60 (Qwen card); MIRACL nDCG@10 56.8 (Arctic card) / 69.2 (Nomic card, post-2024-07 corrected eval) |
| snowflake-arctic-embed-l-v2.0 | 568M | 1024 (MRL→256) | 8192 | `snowflake-arctic-embed2:568m` (1.2GB, 8K) | Apache-2.0 | MIRACL(4) 55.8, CLEF full 54.3, BEIR 55.6 (own card); MIRACL 66.0 (Nomic card) |
| multilingual-e5-large(-instruct) | 560M | 1024 | 512 | **not in Ollama library** (404) | MIT | me5-large-instruct MMTEB retrieval 57.12 (Qwen card); mE5-large MIRACL 66.5 (Nomic card) |
| nomic-embed-text-v2-moe | 475M total (305M active per card table) | 768 (MRL→256) | 512 | `nomic-embed-text-v2-moe:latest` (958MB, 512) | Apache-2.0 | MIRACL 65.80, BEIR 52.86 |
| granite-embedding-278m-multilingual | 278M | 768 | 512 | `granite-embedding:278m` (563MB, 512) | Apache-2.0 | MIRACL(18) 58.3; MTEB Spanish(2) 52.6 |
| embeddinggemma-300m | 303M | 768 (**UNVERIFIED**, HF card gated) | 2K (Ollama) | `embeddinggemma:300m` (622MB; qat-q4_0 239MB); needs Ollama ≥0.11 | Gemma terms | not fetched |
| jina-embeddings-v3 | 572M | — | — | not in Ollama library | **CC-BY-NC-4.0** (exclude) | — |

Sources: https://huggingface.co/Qwen/Qwen3-Embedding-8B · https://huggingface.co/BAAI/bge-m3 · https://huggingface.co/Snowflake/snowflake-arctic-embed-l-v2.0 · https://huggingface.co/nomic-ai/nomic-embed-text-v2-moe · https://huggingface.co/ibm-granite/granite-embedding-278m-multilingual · https://ollama.com/library/embeddinggemma

Note: scores come from different cards, eval setups and benchmark subsets — compare only within one table (e.g. the Qwen MMTEB table, scraped from the MTEB leaderboard on 2025-05-24). Run your own en/es retrieval eval before choosing.

**Rerankers**

| Model | Params | Ctx | License | Scores (Qwen card; rerank top-100 from Qwen3-Emb-0.6B) | Ollama |
|---|---|---|---|---|---|
| Qwen3-Reranker-8B | 8.19B | 32K | Apache-2.0 | MMTEB-R **72.94**, MTEB-R 69.02 | community only (e.g. `dengcao/Qwen3-Reranker-8B`) |
| Qwen3-Reranker-4B | 4B | 32K | Apache-2.0 | MMTEB-R 72.74 | community only |
| Qwen3-Reranker-0.6B | 0.6B | 32K | Apache-2.0 | MMTEB-R 66.36 | community only |
| bge-reranker-v2-m3 | 568M | — | Apache-2.0 | MMTEB-R 58.36 | community only (`dengcao/bge-reranker-v2-m3`) |

Sources: https://huggingface.co/Qwen/Qwen3-Reranker-8B ; https://huggingface.co/BAAI/bge-reranker-v2-m3 ; https://ollama.com/search?q=reranker

**Ollama has no native rerank API**: upstream [issue 3368](https://github.com/ollama/ollama/issues/3368), "Reranking models," and [pull request 14172](https://github.com/ollama/ollama/pull/14172) / [pull request 11328](https://github.com/ollama/ollama/pull/11328) were open when surveyed. Community "reranker" uploads only run as generative/embedding models. Serve rerankers via something else (e.g. llama.cpp server rerank mode, HF TEI, Infinity, vLLM — **UNVERIFIED** current versions) and point Open WebUI's `RAG_EXTERNAL_RERANKER_URL` at it.
