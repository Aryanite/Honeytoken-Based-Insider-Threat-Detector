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

*Abstract*—Perimeter firewalls do not stop an internal user who already holds valid network credentials. Honeytokens establish a focused tripwire signal in that trust zone; still, alerting on every individual touch generates noise from backups, vulnerability scanners, authorized drills, and ordinary multi-file admin work. We built the Honeytoken Insider Threat Detector (HITD), a single-process platform applying FastAPI, SQLAlchemy with SQLite in WAL mode, and React; this architecture combines four non-functional synthetic token types, strict path and payload safety checks, six YAML rules (R1–R6), non-destructive suppression labels, sliding-window incident clustering, and a bounded 0–100 score that prints its factor weights alongside benign explanations. Parameters were tuned only on seeds 1–10 and frozen prior to assessing 30 held-out seeds (101–130). On the easy scenario family (S1–S7), incident F1 = 1.0000 is achieved with 0.00 false alerts per run by full HITD (B3). On an adversarial hard family (H1–H7), B3 falls to F1 = 0.6202 ± 0.0313 (Balanced Accuracy 0.5824 ± 0.0340). Slightly higher raw F1 there (0.6358 ± 0.0291, Holm p = 0.0164) is obtained by a trivial count baseline fixed at N = 1 distinct token (B1b) only because it flags every event at 0.000 specificity; in contrast, B3 leads on Balanced Accuracy (p_holm = 1e-5, 30/30 wins) and combined F1 (0.8117 ± 0.0163). Synchronous SQLite WAL persistence sustains 102.21–124.84 events/s through 50k events before slowing to 37.26 events/s at 100k events (286.55 MB DB), while simultaneously async `aiosqlite` runs at 12.05 events/s (1k) and pure in-memory scoring runs at 718.28–759.01 events/s. On live Windows 11 files, `watchdog` captures modify, move, and delete events in 144.91–205.35 ms (and DB/web decoys trigger in 93.15–101.95 ms), whereas read, open, and copy actions emit zero events without kernel audit hooks.

*Index Terms*—honeytokens, insider threat detection, cyber deception, event correlation, explainable risk scoring, reproducible evaluation

= I. Introduction

Insiders, whether employees, contractors, or attackers using stolen internal accounts, already sit inside the network boundary, so perimeter defenses seldom catch exfiltration or sabotage [8], [10]. Deviations can be spotted by behavioral analytics (UEBA) models trained on host and network logs; still, they demand large training datasets, heavy infrastructure, and opaque thresholds that create constant alert fatigue in smaller IT environments [7], [13].

Deception decoys streamline the signal by planting artifacts that no regular workflow needs to touch [1], [6]. In practice, firing an alert on every file touch breaks down as soon as a backup job, antivirus engine, helpdesk script, or shared service account sweeps a directory; single-event alerts also lack context, treating an accidental single click the same way as a sequence where an actor probes files, opens credentials, and reaches an internal database or web route.

We built *HITD* (Honeytoken Insider Threat Detector) as a compact, transparent deception platform for local hosts and lab environments. Our goal here is neither a new ML classifier nor a claim of enterprise attack validation or novelty for honeytokens themselves. Instead, this work offers an open, inspectable engineering artifact with three working parts:
- *Safe Token Lifecycle*: Real credential prefixes and outbound callbacks are blocked by allowlist-inverse regex checks alongside deterministic generation, symlink-checked sandbox placement, and zero-fill removal across four token types (`file_decoy`, `credential_file`, `db_decoy`, `web_decoy`).
- *Rule Correlation and Suppression*: Six YAML rules (R1–R6), non-destructive suppression tags, sliding-window identity clustering, and an additive-exponential 0–100 risk formula enumerate every contributing factor and plausible non-malicious cause.
- *Honest Easy/Hard Evaluation*: Across seven baselines (including a minimal distinct-token counter (`B1b`) and component ablations), a frozen tuning (1–10) vs. held-out (101–130) split pairs with 0%–10% label noise, 1k–100k SQLite WAL sizing, and real Windows collector tests revealing both gains and failure modes.

= II. Background and Related Work

== A. Honeytokens, Honeywords, and Deception Frameworks
Bowen et al. [1] and Ben Salem and Stolfo [2] showed decoy documents catch masqueraders when crafted to look reasonable without leaking operational secrets; Stolfo et al. [3] later paired decoys with behavior profiling in cloud storage. Juels and Rivest [5] broadened deception to password hashes using honeywords verified by an auxiliary server, while recent work constructs decoy text with large language models [15]. HITD takes a stricter deterministic route: static templates carry unambiguous marker strings (`AKIAHITDFAKE`, `.invalid` domains) so an accidental leak can never expose live keys or external hosts.

Almeshekah and Spafford [6], Lu et al. [11], Zhang and Thing [12], and Zhu et al. [14] survey deception planning and defensive models broadly, and practical network or file tripwires exist in open-source tools such as Thinkst Canarytokens, OpenCanary, Sigma rules, and Wazuh. HITD differs in scope by placing four local decoy types behind one Python/SQLite correlation, suppression, and scoring backend.

== B. Insider Threat Telemetry, Correlation, and Baselines
Literature surveys by Homoliak et al. [10], Liu et al. [8], and Yuan and Wu [13] highlight a recurring bottleneck: severe class imbalance and scarce public, accurately labelled insider traces, which pushed earlier work toward synthetic generators such as Glasser and Lindauer [4]. On the correlation side, raw alerts were grouped into coherent attack threads by Valeur et al. [9], while sequential insider behavior was tracked with hidden Markov models by Rashid et al. [7]. Rather than hidden state transitions, deterministic YAML rules and a transparent scoring curve let analysts verify why any incident crossed the alert line.

= III. Threat Model and Platform Scope

HITD runs on authorized local machines or lab servers where an operator plants synthetic decoys inside sandboxed folders, a local SQLite database, and localhost HTTP endpoints; we treat this single-process server host as one trusted boundary protecting the SQLite WAL database and Argon2id/JWT/HMAC secrets. Table I encapsulates the STRIDE-lite controls implemented across ingestion, storage, and token rollout.

Two host-level limits constrain what HITD can observe. First, user-space `watchdog` observers on Windows (`ReadDirectoryChangesW`) fire reliably on file writes, renames, moves, and deletes, but produce zero events on `open`, `read`, or source `copy` calls without kernel hooks (`auditd`, `fanotify`, eBPF, or Windows SACLs), nor does `watchdog` report OS UIDs. Second, a careful attacker who notices `.invalid` or `AKIAHITDFAKE` markers, or spaces touches beyond the correlation window, can evade detection.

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
The backend applies FastAPI and SQLAlchemy 2 over SQLite in WAL mode (128 MB page cache). Event collectors push telemetry into an in-process `asyncio.Queue`, while a five-page React/TypeScript/Recharts UI receives updates via Server-Sent Events (SSE). Every individual input channel (covering `watchdog` filesystem monitoring, `db_decoy_wrapper`, localhost `web_decoy` routes, and the scenario simulator) passes through the same pipeline:

#align(center)[
  #text(size: 8.2pt)[`event → sanitize/store → suppress → R1–R6 → correlate → score → alert/SSE`]
]

Besides the async HTTP handler (`ingest_event`), a synchronous SQLAlchemy Core path (`ingest_event_sync`) sharing the same rule and scoring logic is exposed by HITD. Bypassing Windows `asyncio`/`aiosqlite` thread-queue hops makes bulk ingestion roughly an order of magnitude faster.

== B. Synthetic Token Types, Safety, RBAC, and Audit
Table II breaks down HITD's four decoy classes and default weights. Before writing any token to disk, `tokens/safety.py` executes allowlist-inverse regex checks so produced payloads never match live cloud key prefixes, real domains, or local server secrets; file placement also resolves symlinks against the sandbox root allowlist. HTTP routes enforce Argon2id password hashing, JWT Bearer roles (`viewer`, `analyst`, `admin`), optional HMAC identity pseudonymization, retention cleanup, and an append-only SHA-256 hash-chained `audit_log` validated online or via `scripts/verify_audit.py`:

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

Six YAML-configured rules inspect each event against the actor's recent history: R1 flags any touch (bonus 0); R2 adds +4.0 for >= 3 touches on one token inside 10 min; R3 adds +7.0 for >= 2 distinct tokens in 30 min; R4 adds +12.0 for an ordered escalation (`file->cred->db/web`) within 60 min; R5 adds +4.0 for touches outside 08:00–18:00 UTC or from an unfamiliar host; and R6 adds +10.0 for >= 5 distinct tokens inside 60 s. Hits from allowlisted users, allowlisted hosts, or `authorized_windows` stay in storage with `suppressed=true` for audit review rather than being dropped.

Events from the same identity inside `incident_window_minutes` group into one incident, and each incoming event updates that incident's [0, 100) score:

$ "raw" = sum_(e in I) w(c_e) dot m_"ctx"(e) dot f_"rep"(e) + sum_(r in R_(2..6)(I)) b(r) dot alpha_"supp" $
$ "score" = 100 dot (1 - exp(-"raw" / K)) $

Here $m_"ctx"(e) = min(2.0, product "multipliers")$ folds in off-hours (1.3), unknown host (1.3), prior incident (1.2), and suppression (0.2); repetition scales via $f_"rep"(e) = 1 + 0.25 min(n_"prior", 4)$; and $alpha_"supp" = 0.2$ if every event in $I$ is suppressed (1.0 otherwise). When `score >= alert_threshold_score`, HITD emits a deduped alert per `(incident_id, token_id)` over a 10 min window, attaching factor weights and credible benign explanations.

= VI. Experimental Protocol

== A. Two Scenario Families, Label Noise, and Split Protocol
It is easy to end up with F1 = 1.000 if you write test scenarios with your own rule thresholds in mind. To test where HITD breaks, we kept the original suite as "easy" and created a second "hard" family in YAML alongside symmetric label noise (0%, 5%, 10%):
1. *Easy Family (S1–S7, 80 incidents/seed)*: Allowlisted scanners (S1), benign daytime single touches (S2), off-hours high-value touches (S3), repeated hits (S4), multi-token bursts (S5), ordered escalations (S6), and authorized drills (S7).
2. *Hard Family (H1–H7, YAML-defined)*: Un-allowlisted benign admin/helpdesk audits touching 2–5 tokens (H1), legitimate off-hours on-call single touches (H2), slow-and-low attackers touching 1 token/day across multiple days (H3), low-sensitivity or window-boundary evasion (H4), shared rotating service accounts mixing benign and malicious work (H5), timestamp jitter, duplicates, out-of-order delivery, and missing optional fields (H6), and allowlisted vs. un-allowlisted scanner sweeps (H7).

*Tuning vs. Held-Out Separation*: We searched the grid of `alert_threshold_score` in {15,20,25,30,35}, `K` in {18.75, 25.0, 31.25}, `incident_window_minutes` in {45,60,90}, and distinct-token count `N` in {1..5} strictly on seeds 1–10; selected settings were locked into `configs/frozen_params.yaml` (`threshold=35.0`, `K=18.75`, `window=90 min`, B1b `N=1`, tuning F1 = 0.8188 vs. 0.6475). Every headline metric comes from 30 held-out seeds (101–130), after substantiating 90/90 distinct per-seed SHA-256 dataset hashes across `easy`, `hard`, and `all` (`seeds 101..130`).

== B. Baselines and Statistical Reporting
Seven configurations run on the same event streams: *B0* (alert on every event), *B1* (R1–R2 only), *B1b* (tuned count threshold >= N distinct tokens in window), *B2* (correlation + R1–R4/R6 without R5 or suppression), *B3-no-suppression*, *B3-no-context*, and *B3* (full HITD). Both incident-level and event-level scores are reported with 2,000-resample 95% bootstrap confidence intervals; paired Wilcoxon signed-rank tests across the 30 held-out seeds report win/tie/loss counts and Holm–Bonferroni adjusted p-values (`p_value_holm`), while near-zero-variance pairs are flagged rather than printing inflated $d_z$ effect sizes.

= VII. Results

== A. Held-Out Ablation Across Easy, Hard, and Combined Families
Tables III and IV present the held-out incident- and event-level outcomes across seeds 101–130 (Figs. 1–4). On the *easy* set, B3 achieves incident F1 = 1.0000 ± 0.0000 with 0.00 false alerts/run, ahead of B1b (0.6441, 42.00 false alerts) and B2 (0.6702 ± 0.0163, 22.67 false alerts); removing suppression (`B3-no-suppression`, 0.8068) or context (`B3-no-context`, 0.8485) breaks that 1.0000 score.

On the *hard* family, outcomes diverge sharply: B3 falls to incident F1 = 0.6202 ± 0.0313 (95% CI [0.6090, 0.6309], Balanced Accuracy 0.5824 ± 0.0340, 35.83 ± 4.03 false alerts/run) and event F1 = 0.5412 ± 0.0418. As Table V shows, *B3 actually trails B1b (and B0) on raw hard-family F1* (0.6202 vs. 0.6358, p_holm = 0.016417, 11 wins / 19 losses) because tuning B1b on seeds 1–10 selected N=1, turning it into an "alert on everything" rule with 1.0000 recall and 0.0000 specificity. Even with that F1 quirk, B3 surpasses B1b cleanly on Balanced Accuracy (0.5824 vs. 0.5000, p_holm = 1e-5, 30/30 wins) and Precision (0.5296 vs. 0.4667), while outperforming B2 (0.5393), B3-no-suppression (0.5794), and B3-no-context (0.5830) on Hard F1 (p_holm <= 9e-6). Across the *combined* benchmark, B3 posts F1 = 0.8117 ± 0.0163 and Balanced Accuracy 0.8092 ± 0.0162, winning 30/30 seeds against every comparator (p_holm <= 2e-6).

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
Examining `scenario_coverage.csv` (Fig. 4) pinpoints the hard-family errors: un-allowlisted benign share audits (H1, 0.0000 accuracy) trip R3 and R6; slow-and-low 1 token/day attackers (H3, 0.4292 ± 0.1493) sit outside the 90 min correlation window; benign off-hours on-call touches (H2, 0.4967 ± 0.1520) trigger the R5 multiplier; and low-sensitivity evasion plus telemetry noise degrade H4 (0.6250) and H6 (0.6200 ± 0.0847). Under 0% -> 5% -> 10% flipped labels (Fig. 5), Combined B3 F1 decreases smoothly (0.8117 -> 0.7858 -> 0.7600), while Hard B3 stays nearly flat (0.6202 -> 0.6177 -> 0.6171).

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
Table VI and Fig. 6 contrast in-memory scoring with full SQLite WAL persistence on Windows 11 (16-core Intel64 Family 6 Model 186 Stepping 2, 15.7 GB RAM, Python 3.12.10); in-memory rules execute at 718.28–759.01 events/s (p50 = 1.24–1.28 ms, RSS 178.03–190.24 MB). With synchronous SQLAlchemy Core persistence (`batch=500`), throughput remains at 102.21–124.84 events/s up to 50k events (p95 <= 12.39 ms), then drops to 37.26 events/s at 100k events (p95 = 117.77 ms, p99 = 244.92 ms) once the database reaches 286.55 MB (300,470,272 bytes after WAL checkpoint) and exceeds the 128 MB SQLite page cache. Meanwhile, random UUIDv4 primary keys thrash NTFS pages, and single-stream async `aiosqlite` stalls at 12.05 events/s (1k events) from thread-queue overhead.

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
Table VII summarizes what `experiments/real_collector_validation.py` captured against live sandboxed tokens on Windows 11: `modify` (154.96 ms), `move` (181.50 ms), `delete` (144.91 ms, with alert at 144.91 ms), and mutating enumeration (205.35 ms) were detected by the filesystem watcher, whereas pure `open`, `read`, `copy`, and read-only directory listings produced nothing (`NONE`), confirming the OS watcher boundary. Database and HTTP wrappers fired as expected (`db_decoy.query` alerted in 101.95 ms; `web_decoy.http_request` logged in 93.15 ms), while Linux cross-testing could not run on this build machine (`NOT_RUN`: no WSL2 distro or Docker/Podman VM was present).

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

All 24 backend tests pass (16.88 s), verifying 4,000-token safety generation, sandbox confinement, RBAC, HMAC signing, SQLi/XSS/size caps, audit-chain integrity, and sync/async ingestion parity. Across 3,791 backend LOC, `bandit` found 0 High and 0 Medium issues (16 Low heuristic hits on `token_type` enums), clean-venv `pip-audit` found 0 known CVEs across 80 locked packages (`requirements.lock`), and `ruff` showed 0 logic/style errors alongside 56 documented S105/S106/S107 fixture hits; four SemVer-major `npm audit` build/SSR advisories are triaged in `docs/SECURITY_ASSESSMENT.md`. Non-routable markers with zero network callbacks are carried by decoys, a fresh clean-clone venv run exited 0, and `results/FINAL_NUMBERS.json` links every table value to its source file and command.

*Author Template Disclosure Note*: Submitting authors should adapt the author block for single-blind or double-blind CFP rules and disclose any AI assistance in manuscript preparation per target IEEE publication policy.

= IX. Threats to Validity, Limitations, and Conclusion

Four shortcomings stand out. First, because the same authors wrote S1–S7, H1–H7, and R1–R6, synthetic accuracy cannot prove recall or precision on real enterprise compromises. Second, read-only file access is missed completely by Windows user-space `watchdog`, while Linux `inotify` behavior remains untested here owing to the Windows-only host. Third, no OS PID or UID field is carried by filesystem events; fourth, workflow context and longer state retention are needed by un-allowlisted benign audits (H1, 0.000) and multi-day slow-and-low touches (H3, 0.429).

Overall, HITD provides a compact, inspectable deception platform where every alert weight is explicitly traceable. The held-out easy-vs.-hard split shows that correlation and suppression handle expected multi-step patterns (F1 = 1.0000 on S1–S7; 0.8117 combined) while falling short under hard administrative and slow-and-low ambiguity (F1 = 0.6202), pointing directly toward OS kernel telemetry (`auditd`/`fanotify`/eBPF) and real enterprise logs next.

\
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
