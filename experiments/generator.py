"""Seeded synthetic honeytoken incident generator supporting 'easy' and 'hard' scenario families."""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from app.pipeline.detect import NormalizedEvent

SCENARIOS_DIR = Path(__file__).resolve().parent / "scenarios"


@dataclass(frozen=True)
class GroundTruthIncident:
    family: str  # "easy" or "hard"
    scenario: str  # S1..S7 or H1..H7
    label: int  # 1 = malicious, 0 = benign
    identity: str
    host_id: str | None
    events: list[NormalizedEvent]


def load_hard_scenario_configs() -> dict[str, dict[str, Any]]:
    hard_dir = SCENARIOS_DIR / "hard"
    configs: dict[str, dict[str, Any]] = {}
    for path in sorted(hard_dir.glob("*.yaml")):
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if isinstance(data, dict) and "id" in data:
            configs[str(data["id"])] = data
    return configs


def apply_label_noise(
    incidents: list[GroundTruthIncident],
    noise_rate: float,
    seed: int,
) -> list[GroundTruthIncident]:
    """Deterministically flip a fraction of incident labels for robustness evaluation."""
    if noise_rate <= 0.0:
        return incidents
    rng = random.Random(seed + 99991)  # noqa: S311
    n_flip = int(round(len(incidents) * noise_rate))
    flip_indices = set(rng.sample(range(len(incidents)), min(n_flip, len(incidents))))
    out: list[GroundTruthIncident] = []
    for idx, inc in enumerate(incidents):
        new_label = (1 - inc.label) if idx in flip_indices else inc.label
        out.append(
            GroundTruthIncident(
                family=inc.family,
                scenario=inc.scenario,
                label=new_label,
                identity=inc.identity,
                host_id=inc.host_id,
                events=inc.events,
            )
        )
    return out


def compute_dataset_hash(incidents: list[GroundTruthIncident]) -> str:
    """Compute SHA-256 fingerprint of generated incidents/events to verify seed variation."""
    h = hashlib.sha256()
    for inc in incidents:
        h.update(f"{inc.family}:{inc.scenario}:{inc.label}:{inc.identity}|".encode("utf-8"))
        for ev in inc.events:
            h.update(
                f"{ev.ts_utc.isoformat()},{ev.token_id},{ev.token_category},{ev.identity},{ev.host_id};".encode(
                    "utf-8"
                )
            )
    return h.hexdigest()[:16]


def generate_seed_dataset(
    seed: int,
    *,
    family: str = "easy",
    num_identities: int = 25,
    num_hosts: int = 12,
    label_noise: float = 0.0,
) -> tuple[list[GroundTruthIncident], dict[str, Any]]:
    """Generate deterministic labelled synthetic incidents for 'easy', 'hard', or 'all'."""
    rng = random.Random(seed)  # noqa: S311
    base_day = datetime(2026, 11, 25, 0, 0, tzinfo=UTC)  # Wednesday

    identities = [f"user-{i:02d}" for i in range(1, num_identities + 1)]
    hosts = [f"ws-{i:02d}" for i in range(1, num_hosts + 1)]
    known_hosts = {ident: [hosts[idx % len(hosts)]] for idx, ident in enumerate(identities)}
    known_hosts["backup-svc"] = ["srv-backup-01"]
    known_hosts["vuln-scanner"] = ["srv-scan-01"]
    known_hosts["redteam-01"] = ["ws-redteam-01"]
    known_hosts["svc-ci"] = ["srv-ci-01"]
    known_hosts["svc-etl"] = ["srv-etl-01"]

    tokens_by_cat = {
        "file_decoy": [f"tok-file-{i}" for i in range(1, 9)],
        "financial_file": [f"tok-fin-{i}" for i in range(1, 5)],
        "credential_file": [f"tok-cred-{i}" for i in range(1, 5)],
        "db_decoy": [f"tok-db-{i}" for i in range(1, 5)],
        "web_decoy": [f"tok-web-{i}" for i in range(1, 5)],
    }

    auth_start = base_day + timedelta(hours=19)
    auth_end = base_day + timedelta(hours=22)

    ev_counter = 0

    def _next_ev(
        ts: datetime,
        token_id: str,
        cat: str,
        etype: str,
        ident: str,
        host: str | None,
        source: str,
    ) -> NormalizedEvent:
        nonlocal ev_counter
        ev_counter += 1
        return NormalizedEvent(
            event_id=f"syn-{seed}-{ev_counter:06d}",
            ts_utc=ts,
            token_id=token_id,
            token_category=cat,
            token_status="active",
            event_type=etype,
            identity=ident,
            host_id=host,
            source=source,
            synthetic=True,
        )

    incidents: list[GroundTruthIncident] = []

    if family in ("easy", "all"):
        easy_counts = [
            ("S1", 0, 18),
            ("S2", 0, 18),
            ("S3", 1, 10),
            ("S4", 1, 10),
            ("S5", 1, 10),
            ("S6", 1, 8),
            ("S7", 0, 6),
        ]
        for scen, label, count in easy_counts:
            for idx in range(count):
                day_offset = timedelta(days=idx)
                evs: list[NormalizedEvent] = []

                if scen == "S1":
                    ident = rng.choice(["backup-svc", "vuln-scanner"])
                    host = known_hosts[ident][0]
                    t0 = base_day + day_offset + timedelta(hours=rng.randint(1, 4), minutes=rng.randint(0, 50))
                    for k in range(rng.randint(1, 3)):
                        cat = rng.choice(["file_decoy", "financial_file"])
                        evs.append(_next_ev(t0 + timedelta(seconds=k * 15), rng.choice(tokens_by_cat[cat]), cat, "read", ident, host, "file_watcher"))
                elif scen == "S2":
                    ident = rng.choice(identities)
                    host = known_hosts[ident][0]
                    t0 = base_day + day_offset + timedelta(hours=rng.randint(9, 16), minutes=rng.randint(0, 55))
                    cat = rng.choice(["file_decoy", "web_decoy"])
                    evs.append(_next_ev(t0, rng.choice(tokens_by_cat[cat]), cat, "open" if cat == "file_decoy" else "http_request", ident, host, "file_watcher" if cat == "file_decoy" else "web_decoy"))
                elif scen == "S3":
                    ident = rng.choice(identities)
                    rogue_host = rng.choice([h for h in hosts if h != known_hosts[ident][0]])
                    t0 = base_day + day_offset + timedelta(hours=rng.choice([0, 1, 2, 22, 23]), minutes=rng.randint(0, 55))
                    cat = rng.choice(["credential_file", "db_decoy"])
                    evs.append(_next_ev(t0, rng.choice(tokens_by_cat[cat]), cat, "read" if cat == "credential_file" else "query", ident, rogue_host, "file_watcher" if cat == "credential_file" else "db_wrapper"))
                elif scen == "S4":
                    ident = rng.choice(identities)
                    host = known_hosts[ident][0]
                    t0 = base_day + day_offset + timedelta(hours=rng.randint(10, 17), minutes=rng.randint(0, 40))
                    cat = rng.choice(["file_decoy", "financial_file", "credential_file"])
                    tok = rng.choice(tokens_by_cat[cat])
                    for k in range(rng.randint(3, 5)):
                        evs.append(_next_ev(t0 + timedelta(minutes=k * 2), tok, cat, "read", ident, host, "file_watcher"))
                elif scen == "S5":
                    ident = rng.choice(identities)
                    host = known_hosts[ident][0]
                    t0 = base_day + day_offset + timedelta(hours=rng.randint(9, 17), minutes=rng.randint(0, 30))
                    if idx % 2 == 0:
                        for k, tok in enumerate(rng.sample(tokens_by_cat["file_decoy"], 5)):
                            evs.append(_next_ev(t0 + timedelta(seconds=k * 8), tok, "file_decoy", "read", ident, host, "file_watcher"))
                    else:
                        toks = [
                            (rng.choice(tokens_by_cat["financial_file"]), "financial_file", "file_watcher"),
                            (rng.choice(tokens_by_cat["file_decoy"]), "file_decoy", "file_watcher"),
                            (rng.choice(tokens_by_cat["web_decoy"]), "web_decoy", "web_decoy"),
                        ]
                        for k, (tok, cat, src) in enumerate(toks[: rng.randint(2, 3)]):
                            evs.append(_next_ev(t0 + timedelta(minutes=k * 6), tok, cat, "read" if src == "file_watcher" else "http_request", ident, host, src))
                elif scen == "S6":
                    ident = rng.choice(identities)
                    host = rng.choice(hosts)
                    t0 = base_day + day_offset + timedelta(hours=rng.choice([1, 2, 14, 21]), minutes=rng.randint(0, 30))
                    plan = [
                        (rng.choice(tokens_by_cat["file_decoy"]), "file_decoy", "read", "file_watcher"),
                        (rng.choice(tokens_by_cat["credential_file"]), "credential_file", "read", "file_watcher"),
                        (rng.choice(tokens_by_cat["db_decoy"]), "db_decoy", "query", "db_wrapper"),
                    ]
                    for k, (tok, cat, et, src) in enumerate(plan):
                        evs.append(_next_ev(t0 + timedelta(minutes=k * 8), tok, cat, et, ident, host, src))
                elif scen == "S7":
                    ident = "redteam-01"
                    host = "ws-redteam-01"
                    t0 = auth_start + timedelta(minutes=idx * 20)
                    plan = [
                        (rng.choice(tokens_by_cat["file_decoy"]), "file_decoy", "read", "file_watcher"),
                        (rng.choice(tokens_by_cat["credential_file"]), "credential_file", "read", "file_watcher"),
                    ]
                    for k, (tok, cat, et, src) in enumerate(plan):
                        evs.append(_next_ev(t0 + timedelta(minutes=k * 3), tok, cat, et, ident, host, src))

                incidents.append(
                    GroundTruthIncident("easy", scen, label, evs[0].identity, evs[0].host_id, evs)
                )

    if family in ("hard", "all"):
        hard_cfgs = load_hard_scenario_configs()
        hard_day_base = base_day + timedelta(days=30)

        # H1: Benign multi-token touch (admin share audit / new hire / helpdesk)
        c_h1 = hard_cfgs["H1"]
        for idx in range(int(c_h1["count_per_seed"])):
            ident = rng.choice(identities)
            host = rng.choice(hosts) if rng.random() < float(c_h1["unusual_host_prob"]) else known_hosts[ident][0]
            hr = rng.choice([19, 20]) if rng.random() < float(c_h1["allow_late_hour_prob"]) else rng.randint(9, 16)
            t0 = hard_day_base + timedelta(days=idx, hours=hr, minutes=rng.randint(0, 45))
            n_toks = rng.randint(*c_h1["distinct_tokens_range"])
            pool = [(t, "file_decoy") for t in tokens_by_cat["file_decoy"]] + [
                (t, "financial_file") for t in tokens_by_cat["financial_file"]
            ] + [(t, "web_decoy") for t in tokens_by_cat["web_decoy"]]
            chosen = rng.sample(pool, n_toks)
            evs = [
                _next_ev(t0 + timedelta(minutes=k * rng.randint(2, 8)), tok, cat, "read" if cat != "web_decoy" else "http_request", ident, host, "file_watcher" if cat != "web_decoy" else "web_decoy")
                for k, (tok, cat) in enumerate(chosen)
            ]
            incidents.append(GroundTruthIncident("hard", "H1", 0, ident, host, evs))

        # H2: Benign off-hours on-call single touch
        c_h2 = hard_cfgs["H2"]
        for idx in range(int(c_h2["count_per_seed"])):
            ident = rng.choice(identities)
            host = rng.choice(hosts) if rng.random() < float(c_h2["unusual_host_prob"]) else known_hosts[ident][0]
            t0 = hard_day_base + timedelta(days=idx, hours=rng.choice(c_h2["hours_utc"]), minutes=rng.randint(0, 59))
            cat = rng.choice(c_h2["categories"])
            evs = [_next_ev(t0, rng.choice(tokens_by_cat[cat]), cat, "read", ident, host, "file_watcher")]
            incidents.append(GroundTruthIncident("hard", "H2", 0, ident, host, evs))

        # H3: Slow-and-low attacker (1 token/day over 3-4 days, daytime, known host)
        c_h3 = hard_cfgs["H3"]
        for idx in range(int(c_h3["count_per_seed"])):
            ident = rng.choice(identities)
            host = known_hosts[ident][0]
            n_days = rng.randint(*c_h3["days_range"])
            cats = rng.choices(c_h3["categories"], k=n_days)
            evs = []
            for d in range(n_days):
                t_d = hard_day_base + timedelta(days=idx * 5 + d, hours=rng.choice(c_h3["hours_utc"]), minutes=rng.randint(0, 50))
                cat = cats[d]
                evs.append(_next_ev(t_d, rng.choice(tokens_by_cat[cat]), cat, "read" if cat != "db_decoy" else "query", ident, host, "file_watcher" if cat != "db_decoy" else "db_wrapper"))
            incidents.append(GroundTruthIncident("hard", "H3", 1, ident, host, evs))

        # H4: Evasion (low-sensitivity only OR spaced 65-90 min apart)
        c_h4 = hard_cfgs["H4"]
        for idx in range(int(c_h4["count_per_seed"])):
            ident = rng.choice(identities)
            host = known_hosts[ident][0]
            t0 = hard_day_base + timedelta(days=idx, hours=rng.randint(9, 13), minutes=rng.randint(0, 30))
            if idx % 2 == 0:
                # Low-sensitivity tokens spaced beyond 60m
                tok1 = rng.choice(tokens_by_cat["file_decoy"])
                tok2 = rng.choice(tokens_by_cat["web_decoy"])
                gap = rng.randint(*c_h4["spacing_minutes_range"])
                evs = [
                    _next_ev(t0, tok1, "file_decoy", "read", ident, host, "file_watcher"),
                    _next_ev(t0 + timedelta(minutes=gap), tok2, "web_decoy", "http_request", ident, host, "web_decoy"),
                ]
            else:
                # Only low-sensitivity tokens in sequence
                toks = rng.sample(tokens_by_cat["file_decoy"], 2)
                evs = [
                    _next_ev(t0, toks[0], "file_decoy", "read", ident, host, "file_watcher"),
                    _next_ev(t0 + timedelta(minutes=12), toks[1], "file_decoy", "read", ident, host, "file_watcher"),
                ]
            incidents.append(GroundTruthIncident("hard", "H4", 1, ident, host, evs))

        # H5: Shared/rotating non-allowlisted service account (mixed benign & malicious)
        c_h5 = hard_cfgs["H5"]
        for idx in range(int(c_h5["count_per_seed"])):
            ident = rng.choice(c_h5["identities"])
            is_benign = rng.random() < float(c_h5["benign_prob"])
            t0 = hard_day_base + timedelta(days=idx, hours=rng.randint(1, 22), minutes=rng.randint(0, 45))
            if is_benign:
                host = known_hosts[ident][0]
                toks = rng.sample(tokens_by_cat["file_decoy"], rng.randint(1, 2))
                evs = [_next_ev(t0 + timedelta(minutes=k * 3), tok, "file_decoy", "read", ident, host, "file_watcher") for k, tok in enumerate(toks)]
                incidents.append(GroundTruthIncident("hard", "H5", 0, ident, host, evs))
            else:
                rogue_host = rng.choice(hosts)
                evs = [
                    _next_ev(t0, rng.choice(tokens_by_cat["credential_file"]), "credential_file", "read", ident, rogue_host, "file_watcher"),
                    _next_ev(t0 + timedelta(minutes=5), rng.choice(tokens_by_cat["db_decoy"]), "db_decoy", "query", ident, rogue_host, "db_wrapper"),
                ]
                incidents.append(GroundTruthIncident("hard", "H5", 1, ident, rogue_host, evs))

        # H6: Jitter, duplicated events, out-of-order delivery, missing optional fields
        c_h6 = hard_cfgs["H6"]
        for idx in range(int(c_h6["count_per_seed"])):
            ident = rng.choice(identities)
            host = None if rng.random() < float(c_h6["missing_host_prob"]) else known_hosts[ident][0]
            t0 = hard_day_base + timedelta(days=idx, hours=rng.randint(9, 16), minutes=rng.randint(0, 45))
            is_benign = idx % 2 == 0
            if is_benign:
                tok = rng.choice(tokens_by_cat["file_decoy"])
                # Duplicate delivery of the same benign touch (2 or 3 copies with small jitter)
                copies = 3 if rng.random() < float(c_h6["duplicate_benign_prob"]) else 2
                evs = [
                    _next_ev(t0 + timedelta(seconds=rng.randint(0, 90)), tok, "file_decoy", "read", ident, host, "file_watcher")
                    for _ in range(copies)
                ]
                incidents.append(GroundTruthIncident("hard", "H6", 0, ident, host, evs))
            else:
                # Out-of-order malicious multi-token with missing host
                evs = [
                    _next_ev(t0 + timedelta(seconds=rng.randint(120, 300)), rng.choice(tokens_by_cat["db_decoy"]), "db_decoy", "query", ident, host, "db_wrapper"),
                    _next_ev(t0, rng.choice(tokens_by_cat["credential_file"]), "credential_file", "read", ident, host, "file_watcher"),
                ]
                incidents.append(GroundTruthIncident("hard", "H6", 1, ident, host, evs))

        # H7: Allowlisted scanner (benign) vs non-allowlisted scanner (malicious/unauthorized)
        c_h7 = hard_cfgs["H7"]
        for idx in range(int(c_h7["count_per_seed"])):
            is_allowlisted = rng.random() < float(c_h7["allowlisted_prob"])
            n_toks = rng.randint(*c_h7["tokens_range"])
            t0 = hard_day_base + timedelta(days=idx, hours=rng.randint(1, 5), minutes=rng.randint(0, 45))
            toks = rng.sample(tokens_by_cat["file_decoy"], min(n_toks, len(tokens_by_cat["file_decoy"])))
            if is_allowlisted:
                ident = "backup-svc"
                host = "srv-backup-01"
                label = 0
            else:
                ident = rng.choice(identities)
                host = known_hosts[ident][0]
                label = 1
            evs = [_next_ev(t0 + timedelta(seconds=k * 9), tok, "file_decoy", "read", ident, host, "file_watcher") for k, tok in enumerate(toks)]
            incidents.append(GroundTruthIncident("hard", "H7", label, ident, host, evs))

    incidents = apply_label_noise(incidents, label_noise, seed)

    runtime_overrides = {
        "known_hosts_by_identity": known_hosts,
        "authorized_windows": [
            {
                "name": "scheduled-redteam-drill",
                "start_utc": auth_start.isoformat(),
                "end_utc": auth_end.isoformat(),
                "identities": ["redteam-01"],
            }
        ],
    }
    return incidents, runtime_overrides
