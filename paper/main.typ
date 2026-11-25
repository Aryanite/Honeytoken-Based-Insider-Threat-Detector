// IEEE-style two-column conference layout compiled natively via Typst (Python typst package)
// Mirrors paper/main.tex strictly from results/FINAL_NUMBERS.json and 100%-PASS references.

#set page(
  paper: "us-letter",
  margin: (x: 0.62in, y: 0.68in),
  columns: 2,
  numbering: "1",
)
#set text(font: ("Times New Roman", "Liberation Serif", "DejaVu Serif"), size: 9.5pt, lang: "en")
#set par(justify: true, leading: 0.52em, first-line-indent: 1em)
#show table: set text(size: 7.4pt)
#set heading(numbering: none)

#show heading.where(level: 1): it => {
  v(0.45em)
  align(center, text(size: 9.5pt, weight: "bold", upper(it.body)))
  v(0.15em)
}

#show heading.where(level: 2): it => {
  v(0.3em)
  text(size: 9pt, style: "italic", weight: "bold", it.body)
  v(0.1em)
}

#place(
  top + center,
  scope: "parent",
  float: true,
  {
    align(center)[
      #text(size: 16pt, weight: "bold")[
        HITD: A Lightweight, Explainable Honeytoken Platform for Insider Threat Detection with Held-Out Easy/Hard Evaluation
      ]
      #v(0.45em)
      #text(size: 10pt)[Anonymous Author(s) / HITD Project Contributors] \
      #text(size: 8.5pt, style: "italic")[Affiliation / Repository Artifact Release v1.0.0 — November 2026 (Adapt for Single/Double-Blind CFP)]
      #v(0.55em)
    ]
  }
)

*Abstract—Insider threats evade perimeter controls because malicious or negligent actors operate with valid credentials inside trusted networks. Although honeytokens provide focused deception telemetry, naive per-touch alerting triggers frequent false alarms from automated backup or vulnerability-scanning services, authorized drills, and benign multi-file administrative work while omitting cross-event incident context. We present the Honeytoken Insider Threat Detector (HITD), a lightweight, single-process, explainable platform built on FastAPI, SQLAlchemy/SQLite (WAL mode), and React. Rather than proposing a new machine-learning algorithm or claiming novelty for honeytokens, we contribute an open, reproducible system combining four non-functional synthetic token types, strict path/safety invariants, six YAML-configured deterministic rules (R1–R6), non-destructive suppression labelling, sliding-window incident correlation, and a bounded (0–100) risk score with factor explanations. Evaluating frozen parameters (tuned on seeds 1–10) across 30 independent held-out seeds (101–130), full HITD (B3) achieves incident F1 = 1.0000 on easy scenarios (S1–S7, 0.00 false alerts/run), but drops to F1 = 0.6202 ± 0.0313 (Balanced Accuracy 0.5824 ± 0.0340) on an adversarial hard scenario family (H1–H7), where an N = 1 distinct-token baseline (B1b) attains slightly higher raw F1 (0.6358 ± 0.0291, Holm p = 0.0164) at 0.000 specificity while B3 leads on Balanced Accuracy (p_holm = 1e-5, 30/30 wins) and combined F1 (0.8117 ± 0.0163). End-to-end synchronous SQLite WAL persistence sustains 102.21–124.84 events/s up to 50k events and 37.26 events/s at 100k events (286.55 MB DB), compared to 12.05 events/s over async `aiosqlite` (1k) and 718.28–759.01 events/s in-memory. A small real-collector functional check on Windows 11 measures 93.15–205.35 ms action-to-event latency for file modify/move/delete, DB queries, and web requests, while empirically confirming that `watchdog` misses file opens, reads, and copies without kernel audit hooks.*

*Index Terms—honeytokens, insider threat detection, cyber deception, event correlation, explainable risk scoring, reproducible evaluation*

= I. Introduction

Insider threats—data exfiltration, sabotage, and unauthorized access by employees, contractors, or compromised internal accounts—bypass conventional boundary controls because the actor holds valid access inside the trust zone [8], [10]. Statistical and deep-learning user and entity behavior analytics (UEBA) models trained on high-volume audit telemetry frequently suffer from alert fatigue, opaque risk scores, and heavy deployment requirements for small- and medium-sized organizations [7], [13].

Cyber deception offers an asymmetric signal by placing decoy artifacts (honeytokens) that have no legitimate operational role [1], [6]. Yet deploying naive per-touch alerts in real environments creates noisy false positives whenever backup agents, vulnerability scanners, helpdesk personnel, or shared service accounts touch monitored paths, and fails to distinguish a brief benign interaction from multi-step credential harvesting.

We present *HITD* (Honeytoken Insider Threat Detector), a lightweight, explainable, and reproducible deception platform designed for local and small-enterprise networks. We explicitly do *not* claim novelty of honeytokens, a new learning algorithm, state-of-the-art intrusion detection accuracy, or validation on real enterprise attacks. Instead, our contribution is a rigorously packaged engineering and evaluation artifact offering:
- *Safe Multi-Type Deception Lifecycle*: Synthetic generation, symlink-safe sandbox deployment, and zero-fill deletion across four token types (`file_decoy`, `credential_file`, `db_decoy`, `web_decoy`) enforced by allowlist-inverse regex checks and zero outbound callbacks.
- *Explainable Correlation and Suppression*: Six YAML rules (R1–R6), non-destructive suppression labelling, sliding-window incident clustering, and a bounded 0–100 risk formula outputting factor weights and non-malicious alternatives.
- *Held-Out Easy/Hard Ablation and Collector Grounding*: A frozen tuning/held-out evaluation comparing seven baselines (including simple count threshold `B1b` and component ablations), 0%–10% label noise, 1k–100k SQLite WAL benchmarks, and live Windows collector coverage measurements—highlighting both wins and honest failure modes.

= II. Background and Related Work

== A. Honeytokens, Honeywords, and Deception Frameworks
Bowen et al. [1] and Ben Salem and Stolfo [2] showed that strategically placed decoy documents trap insider masqueraders when decoys balance realism and isolation, while Stolfo et al. [3] integrated decoys with user behavior profiling in cloud storage. Juels and Rivest [5] generalized token deception to authentication via honeywords verified by an isolated auxiliary service. Recent work uses large language models to generate realistic decoy text [15]; in contrast, HITD uses deterministic non-functional templates with explicit marker strings (`AKIAHITDFAKE`, `.invalid` domains) so real credentials can never leak.

Broader deception taxonomies and planning models are surveyed by Almeshekah and Spafford [6], Lu et al. [11], Zhang and Thing [12], and Zhu et al. [14]. Open-source ecosystem tools such as Canarytokens, OpenCanary, Sigma rule repositories, and Wazuh provide practical tripwire tokens and host rules, whereas HITD unifies four local decoy surfaces inside one single-process incident correlation, suppression, and scoring backend.

== B. Insider Threat Telemetry, Correlation, and Baselines
Surveys by Homoliak et al. [10], Liu et al. [8], and Yuan and Wu [13] highlight the difficulty of insider threat evaluation due to class imbalance and scarcity of realistic labelled traces, motivating synthetic testbeds such as Glasser and Lindauer's work [4]. Valeur et al. [9] established multi-step alert correlation pipelines to aggregate raw intrusion alerts into attack threads, and Rashid et al. [7] modeled sequential insider actions via hidden Markov models. HITD adapts deterministic rule correlation and transparent additive-exponential scoring so SOC analysts can inspect exact factor contributions and benign explanations alongside every score.

= III. Threat Model and Platform Scope

HITD targets authorized local or laboratory hosts where an operator deploys synthetic decoys inside confined sandbox directories, local SQLite tables, and localhost HTTP endpoints. We assume a single-process trusted server boundary protecting the SQLite WAL file and Argon2id/JWT/HMAC keys. Using a lightweight STRIDE analysis (Table I), we harden ingestion, storage, and deployment APIs against spoofing, audit tampering, path escapes, log injection, and accidental secret exposure.

OS-level telemetry limits are explicit: user-space `watchdog` observers reliably detect filesystem writes, moves, and deletes on Windows (`ReadDirectoryChangesW`), whereas file `open`, `read`, and source `copy` events produce zero notifications without kernel audit hooks (`auditd`, `fanotify`, eBPF, or Windows SACLs), and `watchdog` does not expose OS user UIDs. Attackers who recognize non-functional markers (`.invalid`, `AKIAHITDFAKE`) or space touches outside the correlation window can evade detection.

#figure(
  table(
    columns: 3,
    stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 5 { (bottom: 0.8pt) } else { none },
    align: (left, left, left),
    [*Threat Surface*], [*Control Implemented*], [*Residual Risk*],
    [Spoofed ingestion], [JWT RBAC / HMAC-SHA256 (±300 s)], [Compromised collector key],
    [Audit tampering], [SHA-256 hash-chained `audit_log`], [Local OS root file truncation],
    [Path traversal], [Symlink resolution + root allowlist], [Broadly misconfigured root],
    [Secret leakage], [Allowlist-inverse safety check; no callbacks], [Weak operator `.env` JWT secret],
    [DoS / injection], [16 KB / 4 KB caps, rate limit, sanitization], [Flood above single-writer limit],
  ),
  caption: [STRIDE-Lite Threat Model and Mitigations in HITD.]
)

= IV. System Design

== A. Single-Process Architecture
HITD consists of a FastAPI backend, SQLAlchemy 2 persistence backed by SQLite in WAL mode (128 MB page cache), an in-process `asyncio.Queue` decoupling event-driven collectors from ingestion, and a five-page React/TypeScript/Recharts console streamed over Server-Sent Events (SSE). Every collector—`watchdog` filesystem watcher, SQLite `db_decoy_wrapper`, localhost `web_decoy` router, and synthetic simulator—feeds one universal pipeline:

#align(center)[
  #text(size: 8.2pt)[`event → sanitize → suppress → R1–R6 → correlate → score → alert/SSE`]
]

In addition to the async HTTP path (`ingest_event`), HITD provides a synchronous SQLAlchemy Core ingestion entrypoint (`ingest_event_sync`) sharing identical rule/scoring logic to avoid Windows `asyncio`/`aiosqlite` thread-queue IPC overhead during bulk ingestion.

== B. Synthetic Token Types, Safety, RBAC, and Audit
Table II lists HITD's four token types and sensitivity weights. `tokens/safety.py` enforces allowlist-inverse regex validation across generated payloads, rejecting real key prefixes, external domains, or server secrets, and deployment resolves symlinks before confining files to configured sandbox roots. API routes enforce Argon2id password verification, JWT Bearer RBAC (`viewer`, `analyst`, `admin`), optional HMAC pseudonymization of identities, retention purges, and an append-only SHA-256 hash-chained `audit_log` verifiable online and via `scripts/verify_audit.py`:

#align(center)[
  #text(size: 8.2pt)[
    $h_i = "SHA256"(h_(i-1) || "ts"_i || "actor"_i || "action"_i || \ "res"_i || "details"_i), quad h_0 = 0^(64)$
  ]
]

#figure(
  table(
    columns: 4,
    stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 4 { (bottom: 0.8pt) } else { none },
    align: (left, left, left, center),
    [*Token Type*], [*Artifact / Surface*], [*Collector / Wrapper*], [*Weight*],
    [`file_decoy`], [Planning / financial CSV], [`watchdog_fs`], [2.0 / 3.0],
    [`credential_file`], [`.env`, `AKIAHITDFAKE`, SSH], [`watchdog_fs`], [5.0],
    [`db_decoy`], [`db_decoy_records` row], [`db_decoy_wrapper`], [4.0],
    [`web_decoy`], [`/decoy/{marker_id}` (4 KB)], [`web_decoy` router], [1.5],
  ),
  caption: [Four Synthetic Non-Functional Token Types and Sensitivity Weights.]
)

= V. Detection, Correlation and Scoring

Six deterministic rules configured in YAML (R1 direct touch, bonus 0; R2 >= 3 same-token touches in 10 min, +4.0; R3 >= 2 distinct tokens in 30 min, +7.0; R4 ordered category sequence file->cred->db/web in 60 min, +12.0; R5 activity outside 08:00–18:00 UTC working hours or unknown host, +4.0; R6 >= 5 distinct tokens in 60 s, +10.0) evaluate every incoming event and its sliding history. Events matching configured allowlisted identities, allowlisted hosts, or `authorized_windows` are persisted with `suppressed=true` rather than discarded.

Events for an identity within `incident_window_minutes` cluster into one incident, whose bounded score in [0, 100) is recomputed per event as:

$ "raw" = sum_(e in I) w(c_e) dot m_"ctx"(e) dot f_"rep"(e) + sum_(r in R_(2..6)(I)) b(r) dot alpha_"supp" $
$ "score" = 100 dot (1 - exp(-"raw" / K)) $

where $m_"ctx"(e) = min(2.0, product "multipliers")$ multiplies off-hours (1.3), unusual host (1.3), prior incident (1.2), and suppression (0.2); $f_"rep"(e) = 1 + 0.25 min(n_"prior", 4)$; and $alpha_"supp" = 0.2$ when every event in $I$ is suppressed (1.0 otherwise). Alerts trigger and dedupe per `(incident_id, token_id)` inside 10 min whenever `score >= alert_threshold_score`, accompanied by factor weights and benign alternative explanations.

= VI. Experimental Protocol

== A. Two Scenario Families, Label Noise, and Split Protocol
To avoid overfitting to easily separable rules, we evaluate two distinct synthetic families plus symmetric label noise (0%, 5%, 10%):
1. *Easy Family (S1–S7, 80 incidents/seed)*: Allowlisted scanners (S1), benign work-hour single touches (S2), off-hours high-value touches (S3), repeated touches (S4), bursts/multi-token (S5), ordered escalation (S6), and authorized red-team drills (S7).
2. *Hard Family (H1–H7, YAML-defined)*: Designed independently of rule thresholds to test edge cases: benign multi-token admin/helpdesk audits (H1, 2–5 tokens), benign on-call off-hours single touches (H2), slow-and-low 1 token/day attackers across days (H3), low-sensitivity/window-spacing evasion (H4), shared rotating service accounts with mixed benign/malicious touches (H5), timestamp jitter/duplicates/out-of-order/missing fields (H6), and allowlisted vs. non-allowlisted scanner enumeration (H7).

*Tuning vs. Held-Out Separation*: A parameter grid (`alert_threshold_score` in {15,20,25,30,35}, `K` in {18.75, 25.0, 31.25}, `incident_window_minutes` in {45,60,90}) and simple count baseline `N` in {1..5} were tuned strictly on seeds 1–10 and frozen in `configs/frozen_params.yaml` (`threshold=35.0`, `K=18.75`, `window=90 min`, B1b `N=1`, tuning F1 = 0.8188 vs. 0.6475). All headline numbers come from 30 unseen held-out seeds (101–130), verified via 90/90 distinct per-seed SHA-256 dataset hashes across `easy`, `hard`, and `all`.

== B. Baselines and Statistical Reporting
We compare seven configurations on identical event streams: *B0* (every touch), *B1* (R1–R2 only), *B1b* (tuned count threshold >= N distinct tokens in window), *B2* (correlation + R1–R4/R6 without R5/suppression), *B3-no-suppression*, *B3-no-context*, and *B3* (full HITD). Incident-level and event-level precision, recall, F1, specificity, and balanced accuracy are reported separately with 2,000-resample 95% bootstrap confidence intervals. Paired Wilcoxon signed-rank tests over 30 held-out seeds include win/tie/loss counts and Holm–Bonferroni correction (`p_value_holm`); pairs with near-zero difference variance are flagged instead of inflating standardized $d_z$.

= VII. Results

== A. Held-Out Ablation Across Easy, Hard, and Combined Families
Tables III and IV report held-out incident- and event-level metrics across seeds 101–130 (Figs. 1–4). On the *easy* family, full HITD (B3) achieves incident F1 = 1.0000 ± 0.0000 and 0.00 false alerts/run, beating B1b (0.6441, 42.00 false alerts) and B2 (0.6702 ± 0.0163, 22.67 false alerts). Both suppression (`B3-no-suppression` drops to 0.8068) and context (`B3-no-context` drops to 0.8485) are necessary to maintain 1.0000 on S1–S7.

On the *hard* family, B3 falls to incident F1 = 0.6202 ± 0.0313 (95% CI [0.6090, 0.6309], Balanced Accuracy 0.5824 ± 0.0340, 35.83 ± 4.03 false alerts/run) and event F1 = 0.5412 ± 0.0418. Table V reveals an explicit negative result: *B3 loses to B1b (and B0) on raw hard-family F1* (0.6202 vs. 0.6358, p_holm = 0.016417, 11 wins / 19 losses) because B1b (N=1) collapses to alerting on every incident with 1.0000 recall and 0.0000 specificity. However, B3 significantly outperforms B1b on Balanced Accuracy (0.5824 vs. 0.5000, p_holm = 1e-5, 30/30 wins) and Precision (0.5296 vs. 0.4667), and outperforms B2 (0.5393), B3-no-suppression (0.5794), and B3-no-context (0.5830) on Hard F1 (p_holm <= 9e-6). Across the *combined* benchmark, B3 achieves F1 = 0.8117 ± 0.0163 and Balanced Accuracy 0.8092 ± 0.0162, outperforming all six comparators (p_holm <= 2e-6, 30/30 wins).

#place(
  top,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: 8,
      stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y in (6, 12, 14) { (bottom: 0.8pt) } else { none },
      align: (left, left, center, center, center, center, center, center),
      [*Fam.*], [*Baseline*], [*Prec.*], [*Rec.*], [*F1 (95% CI)*], [*Spec.*], [*Bal.Acc*], [*False/Run*],
      [Easy], [B0 / B1b (N=1)], [0.4750], [1.0000], [0.6441 [0.644, 0.644]], [0.0000], [0.5000], [66.5 / 42.0],
      [Easy], [B1 (R1–R2)], [0.9939], [0.2632], [0.4161 [0.415, 0.417]], [0.9984], [0.6308], [0.07 ± 0.25],
      [Easy], [B2 (+Corr.)], [0.6152], [0.7368], [0.6702 [0.665, 0.676]], [0.5810], [0.6589], [22.67 ± 3.25],
      [Easy], [B3-no-suppression], [0.6766], [1.0000], [0.8068 [0.800, 0.814]], [0.5651], [0.7825], [23.87 ± 3.85],
      [Easy], [B3-no-context], [1.0000], [0.7368], [0.8485 [0.849, 0.849]], [1.0000], [0.8684], [0.00 ± 0.00],
      [Easy], [*B3 (Full HITD)*], [*1.0000*], [*1.0000*], [*1.0000* [1.000, 1.000]], [*1.0000*], [*1.0000*], [*0.00 ± 0.00*],
      [Hard], [B0 / B1b (N=1)], [0.4667], [1.0000], [*0.6358* [0.625, 0.646]], [0.0000], [0.5000], [93.6 / 35.2],
      [Hard], [B1 (R1–R2)], [0.3375], [0.0420], [0.0731 [0.054, 0.092]], [0.9335], [0.4878], [2.33 ± 1.03],
      [Hard], [B2 (+Corr.)], [0.4853], [0.6087], [0.5393 [0.524, 0.554]], [0.4324], [0.5205], [53.40 ± 7.73],
      [Hard], [B3-no-suppression], [0.4731], [0.7491], [0.5794 [0.566, 0.592]], [0.2683], [0.5087], [59.23 ± 7.40],
      [Hard], [B3-no-context], [0.5604], [0.6087], [0.5830 [0.570, 0.595]], [0.5797], [*0.5942*], [30.00 ± 4.40],
      [Hard], [*B3 (Full HITD)*], [0.5296], [0.7491], [0.6202 [0.609, 0.631]], [0.4156], [0.5824], [35.83 ± 4.03],
      [All], [B1b (N=1) / B2], [0.473 / 0.552], [1.000 / 0.681], [0.6420 / 0.6096], [0.000 / 0.504], [0.500 / 0.592], [77.0 / 78.4],
      [All], [*B3 (Full HITD)*], [0.7463], [0.8903], [*0.8117* [0.806, 0.818]], [0.7280], [*0.8092*], [36.10 ± 3.56],
    ),
    caption: [Held-Out Incident-Level Performance Across Easy, Hard, and Combined Families (Seeds 101–130).]
  )
)

#figure(
  table(
    columns: 5,
    stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 3 { (bottom: 0.8pt) } else { none },
    align: (left, left, center, center, center),
    [*Fam.*], [*B1b / B2 / B3*], [*Prec.*], [*Rec.*], [*Event F1*],
    [Easy], [B1b / B2 / *B3*], [0.63 / 0.74 / *1.00*], [1.00 / 0.60 / 0.71], [0.771 / 0.664 / *0.829*],
    [Hard], [B1b / B2 / B3], [0.49 / 0.40 / *0.56*], [1.00 / 0.38 / 0.52], [*0.656* / 0.389 / 0.541],
    [All], [B1b / B2 / B3], [0.55 / 0.56 / *0.77*], [1.00 / 0.50 / 0.63], [*0.713* / 0.531 / 0.692],
  ),
  caption: [Held-Out Event-Level Metrics (Seeds 101–130).]
)

#figure(
  table(
    columns: 5,
    stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 7 { (bottom: 0.8pt) } else { none },
    align: (left, left, center, center, center),
    [*Fam.*], [*Metric (B3 vs.)*], [*Diff Mean ± SD*], [*W/T/L*], [*p_holm*],
    [Hard], [F1 vs. B1b], [-0.0156 ± 0.027], [11/0/19], [0.016417],
    [Hard], [F1 vs. B2], [+0.0809 ± 0.032], [30/0/0], [9e-6],
    [Hard], [F1 vs. noSupp], [+0.0408 ± 0.012], [30/0/0], [9e-6],
    [Hard], [F1 vs. noCtx], [+0.0372 ± 0.028], [26/0/4], [4e-6],
    [Hard], [Bal.Acc vs. B1b], [+0.0824 ± 0.034], [30/0/0], [1e-5],
    [All], [F1 vs. B1b], [+0.1698 ± 0.015], [30/0/0], [\<1e-6],
    [All], [F1 vs. B2], [+0.2021 ± 0.016], [30/0/0], [\<1e-6],
  ),
  caption: [Paired Wilcoxon Signed-Rank Tests + Holm Correction (30 Seeds).]
)

== B. Per-Scenario Failure Modes and Label Noise
Scenario breakdown (`scenario_coverage.csv`, Fig. 4) pinpoints exactly why B3 degrades on H1–H7: non-allowlisted benign share audits (H1, accuracy 0.0000) fire R3+R6; slow-and-low 1 token/day attackers (H3, 0.4292 ± 0.1493) miss multi-event correlation outside the 90 min window; benign off-hours on-call touches (H2, 0.4967 ± 0.1520); and low-sensitivity evasion/noise (H4: 0.6250, H6: 0.6200 ± 0.0847). Under injected label noise (0% -> 5% -> 10%, Fig. 5), Combined B3 F1 degrades smoothly from 0.8117 to 0.7858 and 0.7600, while Hard B3 shifts from 0.6202 to 0.6177 and 0.6171.

#figure(
  image("figures/ablation_comparison.png", width: 96%),
  caption: [Held-out incident F1 across easy, hard, and combined families (30 seeds).]
)

#figure(
  image("figures/pr_curves.png", width: 96%),
  caption: [Pooled Precision–Recall curves on combined held-out seeds (101–130).]
)

#figure(
  image("figures/alert_volume_comparison.png", width: 96%),
  caption: [Operational alert burden (alerts per 1k events and false alerts/run).]
)

#figure(
  image("figures/scenario_coverage.png", width: 96%),
  caption: [Per-scenario accuracy across easy (S1–S7) and hard (H1–H7) scenarios.]
)

#figure(
  image("figures/label_noise_robustness.png", width: 96%),
  caption: [Hard-family F1 under 0%, 5%, and 10% flipped label noise.]
)

== C. Throughput, Latency, Memory, and Storage at 100k Events
Table VI and Fig. 6 contrast pure in-memory evaluation against persisted SQLite WAL benchmarks on Windows 11 (16-core Intel64 Family 6 Model 186 Stepping 2, 15.7 GB RAM, Python 3.12.10). In-memory scoring runs at 718.28–759.01 events/s (p50 = 1.24–1.28 ms, RSS 178.03–190.24 MB). With real SQLite WAL persistence enabled via synchronous SQLAlchemy Core (`batch=500`), throughput stays at 102.21–124.84 events/s through 50k events (p95 <= 12.39 ms) before dropping to 37.26 events/s (p95 = 117.77 ms, p99 = 244.92 ms) at 100k events once database size (286.55 MB, 300,470,272 bytes measured after WAL checkpoint) exceeds the 128 MB SQLite page cache and random UUIDv4 primary keys thrash NTFS disk pages. Single-stream async `aiosqlite` hits 12.05 events/s (1k events) due to thread-queue IPC hops.

#figure(
  {
    set text(size: 7.0pt)
    table(
      columns: 6,
      inset: (x: 3.5pt, y: 2.8pt),
      stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y in (4, 9) { (bottom: 0.8pt) } else { none },
      align: (left, right, right, right, right, right),
      [*Mode*], [*Events*], [*Rate*], [*p50 / p95 (ms)*], [*RSS*], [*DB*],
      [In-Memory], [1,000], [759.01 eps], [1.24 / 1.72], [178.03], [—],
      [In-Memory], [10,000], [739.16 eps], [1.28 / 1.85], [178.85], [—],
      [In-Memory], [50,000], [724.96 eps], [1.28 / 1.92], [184.22], [—],
      [In-Memory], [100,000], [718.28 eps], [1.28 / 2.00], [190.24], [—],
      [SQLite Sync], [1,000], [124.84 eps], [8.17 / 9.99], [185.79], [3.04],
      [SQLite Sync], [10,000], [119.68 eps], [8.54 / 10.17], [216.60], [28.74],
      [SQLite Sync], [50,000], [102.21 eps], [9.89 / 12.39], [323.80], [143.26],
      [SQLite Sync], [100,000], [37.26 eps], [11.78 / 117.77], [257.08], [286.55],
      [SQLite Async], [1,000], [12.05 eps], [38.40 / 260.89], [123.72], [3.05],
    )
  },
  caption: [Performance: In-Memory vs. Persisted SQLite WAL (1k–100k Events; RSS & DB in MB).]
)

#figure(
  image("figures/latency_throughput.png", width: 96%),
  caption: [Throughput (log scale) and end-to-end SQLite WAL tail latency.]
)

== D. Small Real-Collector Functional Validation
Table VII summarizes functional validation against real sandboxed artifacts (`experiments/real_collector_validation.py`). Under live Windows 11 execution, `watchdog` captured file `modify` (154.96 ms), `move` (181.50 ms), `delete` (144.91 ms, alert 144.91 ms), and mutating rapid enumeration (205.35 ms). Conversely, `open`, `read`, `copy`, and read-only enumeration emitted zero events (`NONE`), verifying the OS filesystem limitation. Wrapper/HTTP channels triggered reliably (`db_decoy.query` alert in 101.95 ms; `web_decoy.http_request` event in 93.15 ms). Cross-OS Linux comparison was probed via WSL2 and Docker/Podman (`NOT_RUN`: no Linux distro or VM available on the build host).

#figure(
  {
    set text(size: 6.9pt)
    table(
      columns: 5,
      inset: (x: 3.0pt, y: 2.8pt),
      stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 9 { (bottom: 0.8pt) } else { none },
      align: (left, left, center, center, center),
      [*Token Type*], [*Action*], [*Evt*], [*Alrt*], [*Latency (ms)*],
      [`file_decoy`], [`open` / `read` / `copy`], [NO], [NO], [—],
      [`file_decoy`], [`modify` / `move`], [YES], [NO], [154.96 / 181.50],
      [`file_decoy`], [`delete` / `enum_mod`], [YES], [YES], [144.91 / 205.35],
      [`file_decoy`], [`enum_read_only`], [NO], [NO], [—],
      [`credential_file`], [`open` / `read`], [NO], [NO], [—],
      [`credential_file`], [`modify` / `delete`], [YES], [Y / N], [152.63 / 184.61],
      [`db_decoy`], [`query`], [YES], [YES], [101.95],
      [`web_decoy`], [`http_request`], [YES], [NO], [93.15],
      [Linux (WSL2/VM)], [All FS actions], [N/R], [N/R], [Unavailable],
    )
  },
  caption: [Real-Collector Coverage on Windows 11 (N/R = NOT\_RUN on Linux VM).]
)

= VIII. Security, Ethics, and Reproducibility

All 24 automated backend tests pass (16.88 s), including 4,000-token safety generation, sandbox confinement, RBAC, HMAC verification, SQLi/XSS/payload-size fuzz checks, audit-chain verification, and sync/async ingestion parity. Static analysis with `bandit` reported 0 High and 0 Medium findings across 3,791 LOC (16 Low heuristic matches on `token_type` enums), clean-venv `pip-audit` reported 0 known vulnerabilities across 80 pinned dependencies (`requirements.lock`), `ruff` showed 0 style/bug/import issues (56 heuristic S105/S106/S107 enum/fixture matches documented), and 4 SemVer-major `npm audit` build/SSR advisories are triaged in `docs/SECURITY_ASSESSMENT.md`. Ethics and safety are preserved strictly: tokens use reserved non-routable markers with zero outbound callbacks. A clean-clone fresh-venv run exited 0, and `results/FINAL_NUMBERS.json` provides source-file and command provenance for every metric in this paper.

*Author Template Disclosure Note*: Submitting authors should adapt the author block for single-blind or double-blind CFP rules and disclose any AI assistance in manuscript preparation per target IEEE publication policy.

= IX. Threats to Validity, Limitations, and Conclusion

Key threats to validity remain: (1) same-team authorship of S1–S7, H1–H7, and R1–R6 means synthetic benchmarks cannot validate real enterprise recall/precision; (2) real read-only file access on Windows produces zero user-space `watchdog` events, and cross-OS Linux `inotify` telemetry could not be collected on this Windows-only host; (3) filesystem events lack OS PID/UID attribution; and (4) un-allowlisted benign multi-token audits (H1, 0.000) and multi-day slow-and-low touches (H3, 0.429) require longer state retention and workflow-aware baselines.

In conclusion, HITD delivers a transparent, single-process, reproducible honeytoken platform whose honest easy-vs.-hard held-out evaluation quantifies exactly where deterministic correlation and suppression succeed (F1 = 1.0000 on S1–S7; 0.8117 combined) and where hard adversarial/administrative ambiguity (F1 = 0.6202) motivates OS kernel audit telemetry (`auditd`/`fanotify`/eBPF) and real enterprise traces as future work.

= References
#set text(size: 7.9pt)
#set par(first-line-indent: 0em, leading: 0.43em)
[1] B. M. Bowen, S. Hershkop, A. D. Keromytis, and S. J. Stolfo, "Baiting Inside Attackers Using Decoy Documents," in *Security and Privacy in Communication Networks (SecureComm 2009)*, Springer, 2009, pp. 51–70, doi: 10.1007/978-3-642-05284-2_4. \
[2] M. Ben Salem and S. J. Stolfo, "Decoy Document Deployment for Effective Masquerade Attack Detection," in *Detection of Intrusions and Malware, and Vulnerability Assessment (DIMVA 2011)*, LNCS 6739, Springer, 2011, doi: 10.1007/978-3-642-22424-9_3. \
[3] S. J. Stolfo, M. Ben Salem, and A. D. Keromytis, "Fog Computing: Mitigating Insider Data Theft Attacks in the Cloud," in *2012 IEEE Symposium on Security and Privacy Workshops*, 2012, pp. 125–128, doi: 10.1109/SPW.2012.19. \
[4] J. Glasser and B. Lindauer, "Bridging the Gap: A Pragmatic Approach to Generating Insider Threat Data," in *2013 IEEE Security and Privacy Workshops*, 2013, doi: 10.1109/SPW.2013.37. \
[5] A. Juels and R. L. Rivest, "Honeywords: Making Password-Cracking Detectable," in *Proc. 2013 ACM SIGSAC Conf. on Computer & Communications Security (CCS '13)*, 2013, pp. 145–160, doi: 10.1145/2508859.2516671. \
[6] M. H. Almeshekah and E. H. Spafford, "Planning and Integrating Deception into Computer Security Defenses," in *Proc. 2014 New Security Paradigms Workshop (NSPW '14)*, ACM, 2014, doi: 10.1145/2683467.2683482. \
[7] T. Rashid, I. Agrafiotis, and J. R. C. Nurse, "A New Take on Detecting Insider Threats: Exploring the Use of Hidden Markov Models," in *Proc. 8th ACM CCS Int. Workshop on Managing Insider Security Threats (MIST '16)*, 2016, doi: 10.1145/2995959.2995964. \
[8] L. Liu, O. De Vel, Q.-L. Han, J. Zhang, and Y. Xiang, "Detecting and Preventing Cyber Insider Threats: A Survey," *IEEE Commun. Surv. Tutor.*, vol. 20, no. 2, pp. 1397–1417, 2018, doi: 10.1109/COMST.2018.2800740. \
[9] F. Valeur, G. Vigna, C. Kruegel, and R. A. Kemmerer, "A Comprehensive Approach to Intrusion Detection Alert Correlation," *IEEE Trans. Dependable Secure Comput.*, vol. 1, no. 3, pp. 146–169, 2004, doi: 10.1109/TDSC.2004.21. \
[10] I. Homoliak, F. Toffalini, J. Guarnizo, Y. Elovici, and M. Ochoa, "Insight into Insiders and IT: A Survey of Insider Threat Taxonomies, Analysis, Modeling, and Countermeasures," *ACM Comput. Surv.*, vol. 52, no. 2, pp. 35:1–35:40, 2020, doi: 10.1145/3303771. \
[11] Z. Lu, C. Wang, and S. Zhao, "Cyber Deception for Computer and Network Security: Survey and Challenges," *arXiv:2007.14497*, 2020, doi: 10.48550/arXiv.2007.14497. \
[12] L. Zhang and V. L. L. Thing, "Three Decades of Deception Techniques in Active Cyber Defense — Retrospect and Outlook," *Comput. Secur.*, vol. 106, p. 102288, 2021, doi: 10.1016/j.cose.2021.102288. \
[13] S. Yuan and X. Wu, "Deep Learning for Insider Threat Detection: Review, Challenges and Opportunities," *Comput. Secur.*, vol. 104, p. 102221, 2021, doi: 10.1016/j.cose.2021.102221. \
[14] M. Zhu, A. H. Anwar, Z. Wan, J.-H. Cho, C. A. Kamhoua, and M. P. Singh, "A Survey of Defensive Deception: Approaches Using Game Theory and Machine Learning," *IEEE Commun. Surv. Tutor.*, 2021, doi: 10.1109/COMST.2021.3102874. \
[15] D. Reti, N. Becker, T. Angeli, A. Chattopadhyay, D. Schneider, S. Vollmer, and H. D. Schotten, "Act as a Honeytoken Generator! An Investigation into Honeytoken Generation with Large Language Models," *arXiv:2404.16118*, 2024.
