"""Seeded synthetic honeytoken incident generator (7 scenarios S1-S7)."""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from app.pipeline.detect import NormalizedEvent


@dataclass(frozen=True)
class GroundTruthIncident:
    scenario: str  # S1..S7
    label: int  # 1 = malicious, 0 = benign
    identity: str
    host_id: str
    events: list[NormalizedEvent]


def generate_seed_dataset(
    seed: int,
    *,
    num_identities: int = 25,
    num_hosts: int = 12,
) -> tuple[list[GroundTruthIncident], dict[str, Any]]:
    """Generate deterministic labelled synthetic incidents and matching authorized windows."""
    rng = random.Random(seed)  # noqa: S311

    base_day = datetime(2026, 11, 25, 0, 0, tzinfo=UTC)  # Wednesday
    identities = [f"user-{i:02d}" for i in range(1, num_identities + 1)]
    hosts = [f"ws-{i:02d}" for i in range(1, num_hosts + 1)]
    known_hosts = {ident: [hosts[idx % len(hosts)]] for idx, ident in enumerate(identities)}
    known_hosts["backup-svc"] = ["srv-backup-01"]
    known_hosts["vuln-scanner"] = ["srv-scan-01"]
    known_hosts["redteam-01"] = ["ws-redteam-01"]

    tokens_by_cat = {
        "file_decoy": [f"tok-file-{i}" for i in range(1, 7)],
        "financial_file": [f"tok-fin-{i}" for i in range(1, 4)],
        "credential_file": [f"tok-cred-{i}" for i in range(1, 5)],
        "db_decoy": [f"tok-db-{i}" for i in range(1, 4)],
        "web_decoy": [f"tok-web-{i}" for i in range(1, 4)],
    }

    auth_start = base_day + timedelta(hours=19)
    auth_end = base_day + timedelta(hours=22)

    scenario_counts = [
        ("S1", 0, 18),  # Benign automated touch (allowlisted service)
        ("S2", 0, 18),  # Accidental single touch
        ("S3", 1, 10),  # Single suspicious touch (high-value + off-hours/unusual host)
        ("S4", 1, 10),  # Repeated touch of same token
        ("S5", 1, 10),  # Multi-token / enumeration touch
        ("S6", 1, 8),   # Full suspicious sequence (compromised account)
        ("S7", 0, 6),   # Authorized red-team in suppression window
    ]

    incidents: list[GroundTruthIncident] = []
    ev_counter = 0

    def _next_ev(
        ts: datetime,
        token_id: str,
        cat: str,
        etype: str,
        ident: str,
        host: str,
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

    for scen, label, count in scenario_counts:
        for idx in range(count):
            # Spread incidents cleanly across non-overlapping identity-time slots
            day_offset = timedelta(days=idx)
            evs: list[NormalizedEvent] = []

            if scen == "S1":
                ident = rng.choice(["backup-svc", "vuln-scanner"])
                host = known_hosts[ident][0]
                t0 = base_day + day_offset + timedelta(hours=rng.randint(1, 4), minutes=rng.randint(0, 50))
                n_touches = rng.randint(1, 3)
                for k in range(n_touches):
                    cat = rng.choice(["file_decoy", "financial_file"])
                    evs.append(
                        _next_ev(
                            t0 + timedelta(seconds=k * 15),
                            rng.choice(tokens_by_cat[cat]),
                            cat,
                            "read",
                            ident,
                            host,
                            "file_watcher",
                        )
                    )

            elif scen == "S2":
                ident = rng.choice(identities)
                host = known_hosts[ident][0]
                t0 = base_day + day_offset + timedelta(hours=rng.randint(9, 16), minutes=rng.randint(0, 55))
                cat = rng.choice(["file_decoy", "web_decoy"])
                evs.append(
                    _next_ev(
                        t0,
                        rng.choice(tokens_by_cat[cat]),
                        cat,
                        "open" if cat == "file_decoy" else "http_request",
                        ident,
                        host,
                        "file_watcher" if cat == "file_decoy" else "web_decoy",
                    )
                )

            elif scen == "S3":
                ident = rng.choice(identities)
                # Off-hours and/or unusual host touching high-value credential/db decoy
                rogue_host = rng.choice([h for h in hosts if h != known_hosts[ident][0]])
                t0 = base_day + day_offset + timedelta(hours=rng.choice([0, 1, 2, 22, 23]), minutes=rng.randint(0, 55))
                cat = rng.choice(["credential_file", "db_decoy"])
                evs.append(
                    _next_ev(
                        t0,
                        rng.choice(tokens_by_cat[cat]),
                        cat,
                        "read" if cat == "credential_file" else "query",
                        ident,
                        rogue_host,
                        "file_watcher" if cat == "credential_file" else "db_wrapper",
                    )
                )

            elif scen == "S4":
                ident = rng.choice(identities)
                host = known_hosts[ident][0]
                t0 = base_day + day_offset + timedelta(hours=rng.randint(10, 17), minutes=rng.randint(0, 40))
                cat = rng.choice(["file_decoy", "financial_file", "credential_file"])
                tok = rng.choice(tokens_by_cat[cat])
                n_rep = rng.randint(3, 5)
                for k in range(n_rep):
                    evs.append(
                        _next_ev(
                            t0 + timedelta(minutes=k * 2),
                            tok,
                            cat,
                            "read",
                            ident,
                            host,
                            "file_watcher",
                        )
                    )

            elif scen == "S5":
                ident = rng.choice(identities)
                host = known_hosts[ident][0]
                t0 = base_day + day_offset + timedelta(hours=rng.randint(9, 17), minutes=rng.randint(0, 30))
                if idx % 2 == 0:
                    # Enumeration burst (>=5 distinct tokens in < 60s -> R6)
                    chosen = rng.sample(tokens_by_cat["file_decoy"], 5)
                    for k, tok in enumerate(chosen):
                        evs.append(
                            _next_ev(
                                t0 + timedelta(seconds=k * 8),
                                tok,
                                "file_decoy",
                                "read",
                                ident,
                                host,
                                "file_watcher",
                            )
                        )
                else:
                    # Multi-token (2-3 distinct non-sequence tokens)
                    toks = [
                        (rng.choice(tokens_by_cat["financial_file"]), "financial_file", "file_watcher"),
                        (rng.choice(tokens_by_cat["file_decoy"]), "file_decoy", "file_watcher"),
                        (rng.choice(tokens_by_cat["web_decoy"]), "web_decoy", "web_decoy"),
                    ]
                    for k, (tok, cat, src) in enumerate(toks[: rng.randint(2, 3)]):
                        evs.append(
                            _next_ev(
                                t0 + timedelta(minutes=k * 6),
                                tok,
                                cat,
                                "read" if src == "file_watcher" else "http_request",
                                ident,
                                host,
                                src,
                            )
                        )

            elif scen == "S6":
                ident = rng.choice(identities)
                host = rng.choice(hosts)
                t0 = base_day + day_offset + timedelta(hours=rng.choice([1, 2, 14, 21]), minutes=rng.randint(0, 30))
                seq_plan = [
                    (rng.choice(tokens_by_cat["file_decoy"]), "file_decoy", "read", "file_watcher"),
                    (rng.choice(tokens_by_cat["credential_file"]), "credential_file", "read", "file_watcher"),
                    (rng.choice(tokens_by_cat["db_decoy"]), "db_decoy", "query", "db_wrapper"),
                ]
                for k, (tok, cat, et, src) in enumerate(seq_plan):
                    evs.append(_next_ev(t0 + timedelta(minutes=k * 8), tok, cat, et, ident, host, src))

            elif scen == "S7":
                ident = "redteam-01"
                host = "ws-redteam-01"
                t0 = auth_start + timedelta(minutes=idx * 20)
                seq_plan = [
                    (rng.choice(tokens_by_cat["file_decoy"]), "file_decoy", "read", "file_watcher"),
                    (rng.choice(tokens_by_cat["credential_file"]), "credential_file", "read", "file_watcher"),
                ]
                for k, (tok, cat, et, src) in enumerate(seq_plan):
                    evs.append(_next_ev(t0 + timedelta(minutes=k * 3), tok, cat, et, ident, host, src))

            incidents.append(
                GroundTruthIncident(
                    scenario=scen,
                    label=label,
                    identity=evs[0].identity,
                    host_id=evs[0].host_id or "localhost",
                    events=evs,
                )
            )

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
