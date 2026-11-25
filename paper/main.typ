// IEEE-style two-column conference layout compiled natively via Typst (Python typst package)
// Mirrors paper/main.tex in content, tables, figures, and verified references (target: 6-8 pages).

#set page(
  paper: "us-letter",
  margin: (x: 0.65in, y: 0.75in),
  columns: 2,
)
#set text(font: ("Times New Roman", "Liberation Serif", "DejaVu Serif"), size: 10pt, lang: "en")
#set par(justify: true, leading: 0.56em, first-line-indent: 1em)
#show table: set text(size: 8pt)
#set heading(numbering: none)

#show heading.where(level: 1): it => {
  v(0.55em)
  align(center, text(size: 10pt, weight: "bold", upper(it.body)))
  v(0.2em)
}

#show heading.where(level: 2): it => {
  v(0.35em)
  text(size: 9.5pt, style: "italic", weight: "bold", it.body)
  v(0.15em)
}

#place(
  top + center,
  scope: "parent",
  float: true,
  {
    align(center)[
      #text(size: 17pt, weight: "bold")[
        Honeytoken-Based Insider Threat Detection Through Event Correlation and Context-Aware Risk Scoring: A Lightweight, Explainable Platform
      ]
      #v(0.55em)
      #text(size: 10.5pt)[HITD Project Contributors] \
      #text(size: 9pt, style: "italic")[Local Defensive Security Engineering Artifact — November 2026]
      #v(0.7em)
    ]
  }
)

*Abstract—Insider threats evade conventional perimeter defenses because authorized personnel operate with valid credentials inside trusted boundaries. Honeytokens provide high-signal deception telemetry, yet naive per-touch alerting still generates false alarms from automated backup or vulnerability-scanning services, authorized red-team drills, and accidental user interactions while omitting cross-event incident context. We present the Honeytoken Insider Threat Detector (HITD), a lightweight, single-process, explainable platform built on FastAPI, SQLite (WAL mode), and React. HITD supports four non-functional synthetic token types (file decoys, fake credential files, SQLite database decoy records, and local-only web decoy endpoints) governed by allowlist-inverse credential safety checks and sandbox root path confinement. Incoming events traverse six YAML-configured deterministic rules (R1–R6), non-destructive suppression labelling, 60-minute sliding-window incident correlation, and a bounded saturating risk score (0–100) with per-factor contributions and alternative non-malicious explanations. Across ten seeded synthetic runs covering seven scenarios (80 incidents per seed) and four ablation levels (B0–B3), full HITD (B3) achieves F1 = 1.0000 with 0.00 false alerts per run compared to 67.10 ± 3.07 false alerts for per-touch alerting (B0) and 23.00 ± 2.83 for correlation without context/suppression (B2, Wilcoxon p = 0.001953), while processing 50,000 events at 5,700.44 events/s (p95 = 0.2564 ms). Sensitivity perturbations (±25%) and synthetic label circularity limitations are explicitly quantified.*

*Index Terms—honeytokens, insider threat detection, cyber deception, event correlation, explainable risk scoring, ablation study*

= I. Introduction

Insider threats—encompassing data theft, sabotage, and unauthorized privilege abuse by employees, contractors, or compromised internal accounts—remain among the most difficult security problems because actors already possess legitimate network and host access [1], [2], [3]. Traditional anomaly detectors and user and entity behavior analytics (UEBA) learn historical baselines over high-volume audit logs, often incurring substantial false-positive rates and opaque scores that burden Security Operations Center (SOC) analysts [4], [5], [6].

Cyber deception offers an asymmetric alternative: by deploying honeytokens—digital artifacts with no legitimate operational purpose—any interaction becomes a focused signal of curiosity, misconfiguration, or malicious intent [7], [8], [9]. However, treating every raw honeytoken trigger as an isolated incident reintroduces alert fatigue when automated backup jobs, security scanners, authorized exercises, or accidental file opens occur, and fails to distinguish a single benign browse from a multi-stage escalation chain.

We present the *Honeytoken Insider Threat Detector (HITD)*, an integrated, single-process, explainable deception platform designed for local and laboratory environments. Rather than proposing a new machine-learning algorithm, our contribution lies in the engineering synthesis and empirical ablation of:
- *Multi-type safe deception*: Deterministic generation, sandboxed deployment, and lifecycle management across four non-functional token types (file decoys, fake credential files, SQLite database decoy records, and local web decoy endpoints) enforced by allowlist-inverse regex checks and path-traversal confinement.
- *Deterministic correlation and explainable scoring*: Six YAML-configured detection rules (R1–R6), non-destructive suppression labelling, 60-minute sliding-window incident correlation, and a bounded (0–100) additive-exponential risk formula emitting per-factor contributions and alternative benign explanations.
- *Security-hardened operations and reproducible ablation*: Argon2id/JWT three-role RBAC, HMAC-SHA256 collector authentication, a tamper-evident hash-chained audit log, and a one-command 10-seed evaluation harness comparing four ablation baselines (B0–B3), parameter sensitivity, and pipeline throughput.

= II. Background and Related Work

== A. Honeytokens and Decoy Artifacts
Spitzner formalized honeytokens as non-computational digital decoys (database rows, fake credentials, canary files) embedded inside production workflows [7], building on virtual honeypot concepts [10]. Bowen et al. [8] and Ben Salem and Stolfo [11] demonstrated that decoy documents bait masqueraders when crafted for enticingness and strategic placement, while Stolfo et al. [12] paired decoys with cloud user profiling. Juels and Rivest introduced honeywords to make offline password cracking detectable via isolated honeycheckers [13]. Recent work explores LLM-assisted honeytoken synthesis [14], whereas HITD uses deterministic templates with strict non-functional markers to guarantee zero real-credential leakage.

== B. Deception Platforms and Operational Frameworks
Thinkst Canarytokens [15] and OpenCanary [16] provide widely used tripwire tokens and modular low-interaction honeypots. Almeshekah and Spafford [9] and Zhang and Thing [17] systematized deception planning and lifecycles, while Ferguson-Walter et al. [26] measured decoy-based psychological effects in controlled red-team studies. MITRE Engage [18] and MITRE ATT&CK [19] codify adversary engagement and post-compromise tactics, and Lu et al. [20] and Zhu et al. [21] survey broader deception defenses. Unlike outbound-beaconing Canarytokens or raw OpenCanary daemons, HITD permits zero outbound network calls from any token and unifies file, credential, DB, and local web telemetry inside one incident-scoring backend.

== C. UEBA, SIEM Rules, and Risk-Based Alerting
Insider threat detection surveys by Liu et al. [3], Homoliak et al. [2], and Yuan and Wu [6] document high false-positive rates in statistical and deep-learning UEBA models trained on synthetic benchmarks like CERT [22]. Sigma [23] and Wazuh [24] standardize portable YAML detection rules and host XDR telemetry, while classical correlation engines group multi-step alerts [25]. AlAhmadi et al. [4] interviewed SOC analysts and established that tools must be reliable, explainable, analytical, contextual, and transferable (REACT) to avoid alarm fatigue.

== D. Research Gap
Existing open honeytoken tools typically stop at single-touch alerts without cross-token incident correlation, authorized-window suppression, or transparent multi-factor risk scoring, whereas enterprise SIEM/UEBA stacks require heavy infrastructure and opaque ML tuning. HITD bridges this gap in a single-process platform with reproducible ablation evidence.

= III. Threat Model and Assumptions

HITD targets authorized local or lab environments where an administrator deploys synthetic decoys inside sandboxed filesystems, local SQLite tables, and localhost HTTP routes. We assume a single-process trusted server boundary protecting the SQLite WAL database and HMAC/JWT keys. Table I summarizes our STRIDE-lite threat analysis across the platform and deception surfaces.

#figure(
  table(
    columns: 3,
    stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 5 { (bottom: 0.8pt) } else { none },
    align: (left, left, left),
    [*Threat*], [*Control in HITD*], [*Residual Risk*],
    [Spoofed events], [Analyst JWT or HMAC-SHA256 collector key (±300 s window)], [Compromised collector key can spoof identity],
    [Audit tampering], [SHA-256 hash-chained `audit_log` + verify CLI/API], [OS root could truncate local SQLite file],
    [Path escape], [Symlink-resolved sandbox confinement (`..`, null-byte checks)], [Misconfigured broad sandbox root],
    [Secret leakage], [Allowlist-inverse regexes; discarded ephemeral JWT decoy keys], [Weak admin `.env` JWT secret],
    [DoS / Injection], [16 KB/4 KB caps, rate limiters, log sanitization, ORM params], [Sustained >10k eps flood saturates queue],
  ),
  caption: [STRIDE-Lite Threat Model Summary for HITD.]
)

Operating-system assumptions are explicit: cross-platform `watchdog` reliably captures create/modify/move/delete events on Windows and Linux, whereas read-only (`open`) detection is not guaranteed on Windows/macOS and `watchdog` does not expose OS user UIDs without kernel subsystems (`auditd`, `fanotify`, eBPF, or Windows SACL). Furthermore, attackers who inspect decoy contents and recognize `.invalid` domains or `AKIAHITDFAKE` prefixes may evade interaction.

= IV. System Design

== A. Single-Process Architecture
HITD comprises a FastAPI backend, an async SQLAlchemy 2 + SQLite (WAL mode) store, an in-process `asyncio.Queue` decoupling event-driven collectors from ingestion, and a five-page React/TypeScript/Tailwind/Recharts dashboard receiving Server-Sent Events (SSE) with a 3-second polling fallback. Every telemetry source—the `watchdog` collector, SQLite `db_decoy_wrapper`, localhost `web_decoy` router, and synthetic simulator—converges on one universal ingestion pipeline (Listing 1).

#figure(
  rect(width: 100%, inset: 6pt, stroke: 0.6pt, radius: 3pt)[
    #set text(size: 7.8pt)
    #align(center)[
      *Collectors:* `watchdog` FS | `db_decoy_wrapper` | `/decoy/{id}` | Simulator \
      ↓ (`asyncio.Queue` or `POST /api/v1/events` w/ JWT / HMAC) \
      *Normalize & Store:* Sanitize strings → Optional pseudonymize → SQLite WAL \
      ↓ \
      *Detect & Correlate:* Suppression label → Rules R1–R6 → 60m Incident cluster \
      ↓ \
      *Score & Notify:* Bounded Score (0–100) + Explanations → Dedupe Alert → SSE + Log
    ]
  ],
  caption: [HITD single-process universal event ingestion and detection pipeline.]
)

== B. Four Synthetic Token Types and Safety Invariants
HITD generates four token types (Table II). Safety enforcement in `tokens/safety.py` rejects real credential patterns (`AKIA` without `HITDFAKE`, GitHub/Slack/Stripe/Google keys, real private-key headers), non-reserved domains outside `.invalid`/`.example`/`localhost`, and internal management secrets. Deployment paths resolve all symlinks and reject `..`, null bytes, and paths escaping configured sandbox roots. Secure deletion overwrites filesystem artifacts with zeros and `fsync`s before unlinking.

#figure(
  table(
    columns: 4,
    gutter: 2pt,
    stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 4 { (bottom: 0.8pt) } else { none },
    align: (left, left, left, center),
    [*Token Type*], [*Artifact / Surface*], [*Collector*], [*Weight*],
    [`file_decoy`], [Planning / financial CSV], [`watchdog`], [2.0 / 3.0],
    [`credential_file`], [`.env`, `AKIAHITDFAKE`, SSH], [`watchdog`], [5.0],
    [`db_decoy`], [`db_decoy_records` row], [`db_decoy_wrapper`], [4.0],
    [`web_decoy`], [`/decoy/{marker_id}` route], [`web_decoy` router], [1.5],
  ),
  caption: [Four Synthetic Non-Functional Token Types and Sensitivity Weights.]
)

== C. Access Control and Hash-Chained Audit Log
API endpoints enforce JWT Bearer authentication (Argon2id password hashes) across three roles: `viewer` (read-only dashboards and exports), `analyst` (token lifecycle, event ingestion, alert acknowledgment, incident notes/workflow), and `admin` (user management, collector HMAC key rotation, YAML rule updates, retention purges, and audit verification). Every administrative and triage mutation appends a row to `audit_log` chained via SHA-256:

$ h_i = "SHA256"(h_(i-1) || "ts"_i || "actor"_i || "action"_i || "res"_i || "details"_i) $

with $h_0 = 0^(64)$. Offline (`scripts/verify_audit.py`) and API (`POST /api/v1/audit/verify`) verifiers recompute every link to detect post-hoc row tampering.

= V. Detection, Correlation and Risk Scoring

== A. Deterministic Rules and Non-Destructive Suppression
Six pure-function rules configured in `configs/detection_rules.yaml` (Table III) inspect normalized events and sliding history. Events matching allowlisted identities (`backup-svc`, `vuln-scanner`), allowlisted hosts, or `authorized_windows` are *stored and labelled* (`suppressed=true`) rather than dropped, preserving audit completeness while down-weighting risk.

#figure(
  table(
    columns: 4,
    stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 6 { (bottom: 0.8pt) } else { none },
    align: (left, left, center, center),
    [*ID*], [*Condition*], [*Window*], [*Bonus*],
    [R1], [Active token touched (base event)], [Immediate], [0.0],
    [R2], [≥ 3 touches on same token & identity], [10 min], [4.0],
    [R3], [≥ 2 distinct tokens by same identity], [30 min], [7.0],
    [R4], [Ordered category sequence (e.g., file→cred→db)], [60 min], [12.0],
    [R5], [Off-hours UTC (outside 08–18 M–F) or unknown host], [Per event], [4.0],
    [R6], [≥ 5 distinct tokens touched (enumeration burst)], [60 s], [10.0],
  ),
  caption: [YAML-Configured Deterministic Detection Rules (R1–R6).]
)

== B. Sliding-Window Correlation and Bounded Risk Score
Events sharing `(identity, optional host)` within `incident_window = 60 min` merge into one incident. Upon each event, HITD recomputes the bounded 0–100 score:

$ "raw" = sum_(e in I) w(c_e) dot m_"ctx"(e) dot f_"rep"(e) + sum_(r in R_(2..6)(I)) b(r) dot alpha_"supp" $
$ "score" = 100 dot (1 - exp(-"raw" / K)), quad K = 25.0 $

where $w(c_e) in {1.5, 2.0, 3.0, 4.0, 5.0}$ reflects token sensitivity, $m_"ctx"(e) = min(2.0, product "multipliers")$ combines off-hours (1.3), unusual host (1.3), prior incident (1.2), and suppression (0.2), $f_"rep"(e) = 1 + 0.25 min(n_"prior", 4)$ captures diminishing repeats, and $alpha_"supp" = 0.2$ when all incident events are suppressed (1.0 otherwise). Alerts emit and dedupe per `(incident_id, token_id)` inside 10 min whenever `score >= 25.0`. Every assessment records per-factor contributions, non-malicious `alternative_explanations[]`, and a heuristic confidence tier (`low`/`medium`/`high`—explicitly not a calibrated probability).

= VI. Experimental Setup

We evaluate HITD using a deterministic seeded generator (`experiments/run_all.py --seeds 10`) producing 80 labelled incidents per seed across N = 25 identities, M = 12 hosts, and seven scenarios (Table IV). Four ablation baselines run over identical per-seed event streams (Table V): *B0* (alert on every touch), *B1* (R1–R2 only, per token), *B2* (correlation + R1–R4/R6 without R5 or suppression), and *B3* (full HITD).

#figure(
  table(
    columns: 4,
    stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 7 { (bottom: 0.8pt) } else { none },
    align: (center, left, center, center),
    [*ID*], [*Scenario Description*], [*Label*], [*Count/Seed*],
    [S1], [Automated backup/scanner on allowlisted host], [Benign], [18],
    [S2], [Accidental single touch (work hours, known host)], [Benign], [18],
    [S3], [Single high-value touch off-hours & unknown host], [Malicious], [10],
    [S4], [Repeated touches (3–5×) on same token], [Malicious], [10],
    [S5], [Multi-token (2–3) or 5-token enumeration burst], [Malicious], [10],
    [S6], [Full multi-stage sequence (file → cred → db)], [Malicious], [8],
    [S7], [Authorized red-team drill in suppression window], [Benign], [6],
  ),
  caption: [Seven Synthetic Evaluation Scenarios (80 Incidents per Seed).]
)

#figure(
  table(
    columns: 5,
    stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 4 { (bottom: 0.8pt) } else { none },
    align: (left, center, center, center, center),
    [*Baseline*], [*Rules*], [*Correlation*], [*R5 Context*], [*Suppression*],
    [B0], [Any touch], [No], [No], [No],
    [B1], [R1–R2], [Same token], [No], [No],
    [B2], [R1–R4, R6], [60m window], [No], [No],
    [B3], [R1–R6], [60m window], [Yes], [Yes],
  ),
  caption: [Ablation Baseline Feature Matrix (Alert Threshold = 25.0 for B1–B3).]
)

Incident-level metrics (Precision, Recall, F1, Specificity, Balanced Accuracy, PR-AUC, ROC-AUC, alerts per 1k events, dedupe ratio, false alerts/run, mean time-to-detection in events) are averaged across seeds 1..10, with paired Wilcoxon signed-rank tests comparing B2 vs. B3. Sensitivity is evaluated by varying K and w by ±25%, and runtime throughput/latency/memory are measured across 1,000, 10,000, and 50,000 events on Windows 11 (Python 3.12.10).

= VII. Results

== A. Ablation Performance and Alert Reduction
Table VI and Fig. 1 summarize the 10-seed ablation results. B0 catches all malicious incidents (Recall = 1.0000) but triggers an alert on every touch (1,000.00 alerts/1k events; 67.10 ± 3.07 false alerts/run; Precision = 0.4750). Restricting to single-token rules R1–R2 (B1) suppresses noise (0.10 ± 0.32 false alerts/run) at the cost of missing single-touch high-risk (S3), multi-token (S5), and sequential attacks (S6), dropping Recall to 0.2632 (F1 = 0.4158 ± 0.0027). Adding incident correlation and R3/R4/R6 (B2) raises Recall to 0.7368 and F1 to 0.6701 ± 0.0148, yet still misses S3 (accuracy 0.00, Fig. 4) and triggers 23.00 ± 2.83 false alerts/run on multi-file backups (S1 accuracy 0.3556 ± 0.0987) and authorized drills (S7 accuracy 0.00). Full HITD (B3) achieves F1 = 1.0000, PR-AUC = 1.0000 (Fig. 2), 0.00 false alerts/run, and 394.94 ± 7.55 alerts/1k events (Fig. 3). Paired Wilcoxon tests (Table VII) confirm statistically significant gains for B3 over B2 on F1 (p = 0.001953, dz = 22.33), Precision (p = 0.001953, dz = 14.98), and False Alerts (p = 0.001953, dz = -8.13).

#figure(
  table(
    columns: 6,
    stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 4 { (bottom: 0.8pt) } else { none },
    align: (left, center, center, center, center, center),
    [*Baseline*], [*Prec.*], [*Rec.*], [*F1*], [*Bal.Acc*], [*False/Run*],
    [B0], [0.475], [1.000], [0.644], [0.500], [67.10 ± 3.07],
    [B1], [0.991], [0.263], [0.416], [0.630], [0.10 ± 0.32],
    [B2], [0.615], [0.737], [0.670], [0.659], [23.00 ± 2.83],
    [B3], [1.000], [1.000], [1.000], [1.000], [0.00 ± 0.00],
  ),
  caption: [10-Seed Synthetic Ablation Results (Mean ± SD).]
)

#figure(
  table(
    columns: 5,
    stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 5 { (bottom: 0.8pt) } else { none },
    align: (left, center, center, center, center),
    [*Metric*], [*B2 Mean*], [*B3 Mean*], [*p-value*], [*Effect dz*],
    [F1 Score], [0.6701], [1.0000], [0.001953], [22.33],
    [Precision], [0.6149], [1.0000], [0.001953], [14.98],
    [Bal. Accuracy], [0.6589], [1.0000], [0.001953], [16.13],
    [False Alerts/Run], [23.00], [0.00], [0.001953], [-8.13],
    [Alerts / 1k Events], [428.96], [394.94], [0.001953], [-2.54],
  ),
  caption: [Paired Wilcoxon Signed-Rank Test: B2 vs. B3 (10 Seeds).]
)

#figure(
  image("figures/ablation_comparison.png", width: 98%),
  caption: [Ablation metrics across B0–B3 over 10 synthetic seeds.]
)

#figure(
  image("figures/pr_curves.png", width: 98%),
  caption: [Pooled Precision-Recall curves for B1, B2, and B3 (10 seeds).]
)

#figure(
  image("figures/alert_volume_comparison.png", width: 98%),
  caption: [Alert volume per 1,000 events and false alerts per run.]
)

#figure(
  image("figures/scenario_coverage.png", width: 98%),
  caption: [Per-scenario accuracy across S1–S7 over 10 seeds.]
)

== B. Sensitivity, Throughput, and Storage Overhead
Varying K and token weights by ±25% (Table VIII) shows stable Recall (1.0000) across all nine grid points, while Precision drops to 0.8837 (F1 = 0.9383) at K = 18.75 (0.75×) and to 0.9411 (F1 = 0.9695) at K = 25.0 with 1.25× weights because down-weighted S7 red-team drills cross the 25.0 alert threshold. In load benchmarks (Fig. 5), the pure pipeline sustains 6,736.58 events/s at 1k events (p50 = 0.1509 ms, p95 = 0.1916 ms), 5,828.82 events/s at 10k (p50 = 0.1562 ms, p95 = 0.2416 ms), and 5,700.44 events/s at 50k (p50 = 0.1570 ms, p95 = 0.2564 ms, peak traced memory 0.089 MB). Persisting 500 full-pipeline events to SQLite WAL consumed 2,588,672 bytes, projecting linearly to 493.75 MB per 100k events.

#figure(
  table(
    columns: 5,
    stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 4 { (bottom: 0.8pt) } else { none },
    align: center,
    [*K Factor (K)*], [*Weights*], [*Prec.*], [*Rec.*], [*F1 (Mean ± SD)*],
    [0.75 (18.75)], [0.75 / 1.0 / 1.25], [0.8837], [1.0000], [0.9383 ± 0.000],
    [1.00 (25.00)], [0.75 / 1.00], [1.0000], [1.0000], [1.0000 ± 0.000],
    [1.00 (25.00)], [1.25], [0.9411], [1.0000], [0.9695 ± 0.012],
    [1.25 (31.25)], [0.75 / 1.0 / 1.25], [1.0000], [1.0000], [1.0000 ± 0.000],
  ),
  caption: [Sensitivity of B3 to ±25% Perturbations of K and Weights.]
)

#figure(
  table(
    columns: 5,
    stroke: (x, y) => if y == 0 { (top: 0.8pt, bottom: 0.5pt) } else if y == 4 { (bottom: 0.8pt) } else { none },
    align: center,
    [*Baseline*], [*Alerts / 1k*], [*Dedupe*], [*PR-AUC*], [*Mean TTD (ev)*],
    [B0], [1000.0 ± 0.0], [1.00 ± 0.00], [0.3241], [1.00 ± 0.00],
    [B1], [56.70 ± 2.82], [17.67 ± 0.82], [0.8223], [2.73 ± 0.19],
    [B2], [428.96 ± 9.87], [2.33 ± 0.05], [0.8451], [2.26 ± 0.07],
    [B3], [394.94 ± 7.55], [2.53 ± 0.05], [1.0000], [1.67 ± 0.08],
  ),
  caption: [Operational Alerting, Deduplication, PR-AUC, and Mean Time-to-Detection.]
)

#figure(
  image("figures/latency_throughput.png", width: 98%),
  caption: [Pure detection pipeline throughput and p50/p95 latency.]
)

= VIII. Discussion, Threats to Validity and Limitations

The F1 = 1.0000 score of B3 under nominal parameters must be interpreted strictly within the bounds of our synthetic benchmark:
- *Label circularity and same-team authorship*: The synthetic generator, S1–S7 definitions, and R1–R6 rules were authored by the same team. Thus, B3's separation reflects internal consistency of the rule-and-suppression design, *not* real-world organizational accuracy.
- *Threshold sensitivity*: As Table VIII demonstrates, tightening K or inflating weights causes authorized multi-token drills (S7) to cross the alert boundary, illustrating that suppression multipliers require joint calibration with K and thresholds.
- *OS telemetry and attribution limits*: On Windows and macOS, `watchdog` does not guarantee read-only file detection and never reports per-user UIDs; real endpoint attribution requires `auditd`, `fanotify`, eBPF, or Windows SACLs.
- *Adversarial evasion*: Insiders who inspect synthetic markers (`AKIAHITDFAKE`, `.invalid`) or space touches beyond the 60-minute correlation window can evade multi-stage rules.

== Reproducibility Statement
All evaluation tables (`results/tables/*.csv`), figures (`results/figures/*.png`), and raw per-seed JSON logs (`results/logs/seed_01.json` through `seed_10.json`) are regenerated deterministically via `python experiments/run_all.py --seeds 10` using seeds `1..10` and configuration files in `configs/`. Artifact mappings are recorded in `paper/TRACEABILITY.md`, and every bibliographic citation is verified in `paper/REFERENCE_CHECK.md`.

= IX. Security and Privacy Considerations

All 23 automated backend tests—covering 4,000 generated tokens (1,000 per type), sandbox path traversal (`..`, null bytes, outside paths, symlink escapes), SQL injection query filters, malformed/oversized payloads, control-character log injection, JWT tampering/expiry, 3-role RBAC enforcement, HMAC collector authentication, SSE real-time delivery (\<5 s), and SHA-256 audit-chain tamper detection—pass. Static analysis (`bandit`) reported zero High/Medium issues across 3,322 lines of backend code; `ruff` and `bandit` flagged only benign string-comparison heuristics on `token_type` and development `.env` fallback defaults. Optional HMAC pseudonymization masks identities prior to storage, and retention jobs purge aged events with audited records.

= X. Conclusion and Future Work

HITD demonstrates that combining four non-functional honeytoken types with deterministic rules, 60-minute incident correlation, suppression labelling, and bounded explainable risk scoring substantially reduces synthetic false alerts (67.10 → 0.00 per run) at sub-millisecond per-event pipeline latency. Future work includes integrating OS-level audit collectors (`auditd`/`fanotify`/eBPF), optional SIEM/email connectors, and empirical evaluation on independent enterprise red-team traces.

= References
#set text(size: 8.1pt)
#set par(first-line-indent: 0em, leading: 0.46em)
[1] D. M. Cappelli, A. P. Moore, and R. F. Trzeciak, *The CERT Guide to Insider Threats*. Addison-Wesley, 2012. \
[2] I. Homoliak, F. Toffalini, J. Guarnizo, Y. Elovici, and M. Ochoa, "Insight into Insiders and IT: A Survey of Insider Threat Taxonomies, Analysis, Modeling, and Countermeasures," *ACM Comput. Surv.*, vol. 52, no. 2, 2019, doi: 10.1145/3303771. \
[3] L. Liu, O. De Vel, Q.-L. Han, J. Zhang, and Y. Xiang, "Detecting and Preventing Cyber Insider Threats: A Survey," *IEEE Commun. Surv. Tutor.*, vol. 20, no. 2, pp. 1397–1417, 2018, doi: 10.1109/COMST.2018.2800740. \
[4] B. A. AlAhmadi, L. Axon, and I. Martinovic, "99% False Positives: A Qualitative Study of SOC Analysts' Perspectives on Security Alarms," in *31st USENIX Security Symposium*, 2022. \
[5] T. Rashid, I. Agrafiotis, and J. R. C. Nurse, "A New Take on Detecting Insider Threats: Exploring the Use of Hidden Markov Models," in *Proc. ACM MIST*, 2016, doi: 10.1145/2995959.2995964. \
[6] S. Yuan and X. Wu, "Deep Learning for Insider Threat Detection: Review, Challenges and Opportunities," *Comput. Secur.*, vol. 104, p. 102221, 2021, doi: 10.1016/j.cose.2021.102221. \
[7] L. Spitzner, "Honeytokens: The Other Honeypot," *Symantec SecurityFocus*, Jul. 2003. \
[8] B. M. Bowen, S. Hershkop, A. D. Keromytis, and S. J. Stolfo, "Baiting Inside Attackers Using Decoy Documents," in *SecureComm*, Springer, 2009, pp. 51–70, doi: 10.1007/978-3-642-05284-2_4. \
[9] M. H. Almeshekah and E. H. Spafford, "Planning and Integrating Deception into Computer Security Defenses," in *Proc. NSPW*, ACM, 2014, doi: 10.1145/2683467.2683482. \
[10] N. Provos and T. Holz, *Virtual Honeypots: From Botnet Tracking to Intrusion Detection*. Addison-Wesley, 2007. \
[11] M. B. Salem and S. J. Stolfo, "Decoy Document Deployment for Effective Masquerade Attack Detection," in *DIMVA*, LNCS 6739, Springer, 2011, doi: 10.1007/978-3-642-22424-9_3. \
[12] S. J. Stolfo, M. B. Salem, and A. D. Keromytis, "Fog Computing: Mitigating Insider Data Theft Attacks in the Cloud," in *IEEE SPW*, 2012, pp. 125–128, doi: 10.1109/SPW.2012.19. \
[13] A. Juels and R. L. Rivest, "Honeywords: Making Password-Cracking Detectable," in *Proc. ACM CCS*, 2013, pp. 145–160, doi: 10.1145/2508859.2516671. \
[14] D. Reti et al., "Act as a Honeytoken Generator! An Investigation into Honeytoken Generation with Large Language Models," *arXiv:2404.16118*, 2024. \
[15] Thinkst Applied Research, "Canarytokens Documentation and Source Repository," GitHub, 2025. \
[16] Thinkst Applied Research, "OpenCanary: Modular Low-Interaction Honeypot," GitHub, 2025. \
[17] L. Zhang and V. L. L. Thing, "Three Decades of Deception Techniques in Active Cyber Defense," *Comput. Secur.*, vol. 106, p. 102288, 2021, doi: 10.1016/j.cose.2021.102288. \
[18] The MITRE Corporation, "MITRE Engage: Adversary Engagement Framework," 2024. \
[19] B. E. Strom et al., "MITRE ATT&CK: Design and Philosophy," The MITRE Corporation, Jul. 2018. \
[20] Z. Lu, C. Wang, and S. Zhao, "Cyber Deception for Computer and Network Security: Survey and Challenges," *arXiv:2007.14497*, 2020, doi: 10.48550/arXiv.2007.14497. \
[21] M. Zhu et al., "A Survey of Defensive Deception: Approaches Using Game Theory and Machine Learning," *IEEE Commun. Surv. Tutor.*, 2021. \
[22] J. Glasser and B. Lindauer, "Bridging the Gap: A Pragmatic Approach to Generating Insider Threat Data," in *IEEE SPW*, 2013, doi: 10.1109/SPW.2013.37. \
[23] SigmaHQ, "Sigma: Generic Signature Format for SIEM Systems," GitHub, 2025. \
[24] Wazuh, Inc., "Wazuh Open-Source Security Platform Documentation," 2025. \
[25] F. Valeur, G. Vigna, C. Kruegel, and R. A. Kemmerer, "A Comprehensive Approach to Intrusion Detection Alert Correlation," *IEEE Trans. Dependable Secure Comput.*, vol. 1, no. 3, pp. 146–169, 2004, doi: 10.1109/TDSC.2004.21. \
[26] K. J. Ferguson-Walter, M. M. Major, C. K. Johnson, and D. H. Muhleman, "Examining the Efficacy of Decoy-Based and Psychological Cyber Deception," in *30th USENIX Security Symposium*, 2021.
