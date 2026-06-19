"""
CTPA v3.1 - Portfolio / sector overview
=======================================

Turns the single-company tool into a multi-company OVERVIEW:

  * Sector presets (PKD -> NIS2 group): Polish banks, insurance/financial-market,
    energy/critical-infra, telecom/digital-infra. Each ships with a seed list of
    real entities (verified KRS) so the overview works immediately, and can be
    expanded from GUS BIR1 once a key is configured.
  * A persistent WATCHLIST (JSON on disk) of companies you choose to track.
  * Batch assessment: score every company in a sector/watchlist, RANK by
    probability and by soonest lead time, with the top driver per company.
  * A results CACHE so we don't hammer the free feeds (KEV/HudsonRock) on every
    load; refresh is explicit (per company or whole sector).

Design notes
  - "Cached + on-demand refresh": assessment results are cached in-memory with a
    timestamp; callers ask for a refresh to re-fetch live feeds.
  - Degrades gracefully: with no GUS key, sectors use their seed lists; with no
    network, context-only scores still rank.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional

import ctpa_enrich as enrich
import ctpa_search as search


# ---------------------------------------------------------------------------
# Sector presets (PKD division -> seed companies)
# ---------------------------------------------------------------------------
# Seed entities use verified KRS numbers (validated against api-krs.ms.gov.pl)
# and primary corporate domains (for credential/attack-surface lookups).
@dataclass
class SeedCompany:
    name: str
    krs: str
    domain: str
    vendors: str = ""          # comma list of edge vendors (best-effort)
    software: str = ""         # comma list of declared file-transfer/ERP


SECTORS: Dict[str, Dict] = {
    "banks": {
        "label": "Polish banks (PKD 64)",
        "pkd": "64",
        "seed": [
            SeedCompany("PKO Bank Polski S.A.", "0000026438", "pkobp.pl", "citrix,fortinet"),
            SeedCompany("Bank Pekao S.A.", "0000014843", "pekao.com.pl", "citrix"),
            SeedCompany("Santander Bank Polska S.A. (now Erste Bank Polska)", "0000008723", "santander.pl", "citrix"),
            SeedCompany("ING Bank Slaski S.A.", "0000005459", "ing.pl", "ivanti"),
            SeedCompany("mBank S.A.", "0000025237", "mbank.pl", ""),
            SeedCompany("BNP Paribas Bank Polska S.A.", "0000011571", "bnpparibas.pl", ""),
            SeedCompany("Alior Bank S.A.", "0000305178", "aliorbank.pl", ""),
            SeedCompany("Bank Millennium S.A.", "0000010186", "bankmillennium.pl", ""),
        ],
    },
    "insurance": {
        "label": "Insurance / financial-market (PKD 65/66)",
        "pkd": "65",
        "seed": [
            SeedCompany("PZU S.A.", "0000009831", "pzu.pl", ""),
            SeedCompany("Warta S.A.", "0000016432", "warta.pl", ""),
            SeedCompany("Allianz Polska S.A.", "0000028261", "allianz.pl", ""),
        ],
    },
    "energy": {
        "label": "Energy / critical infrastructure (PKD 35, NIS2)",
        "pkd": "35",
        "seed": [
            SeedCompany("PGE Polska Grupa Energetyczna S.A.", "0000059307", "gkpge.pl", ""),
            SeedCompany("Tauron Polska Energia S.A.", "0000271562", "tauron.pl", ""),
            SeedCompany("Enea S.A.", "0000012483", "enea.pl", ""),
            SeedCompany("Energa S.A.", "0000271591", "energa.pl", ""),
            SeedCompany("ORLEN S.A.", "0000028860", "orlen.pl", "fortinet"),
        ],
    },
    "telecom": {
        "label": "Telecom / digital infrastructure (PKD 61)",
        "pkd": "61",
        "seed": [
            SeedCompany("Orange Polska S.A.", "0000010681", "orange.pl", "citrix,ivanti"),
            SeedCompany("Cyfrowy Polsat S.A.", "0000010078", "cyfrowypolsat.pl", ""),
            SeedCompany("T-Mobile Polska S.A.", "0000391193", "t-mobile.pl", ""),
            SeedCompany("Play (P4 sp. z o.o.)", "0000217207", "play.pl", ""),
        ],
    },
}


# ---------------------------------------------------------------------------
# Watchlist persistence (JSON next to the app / in user dir)
# ---------------------------------------------------------------------------
def _watchlist_path() -> str:
    # Store in the user's home so it survives exe re-deploys.
    base = os.path.join(os.path.expanduser("~"), ".ctpa")
    os.makedirs(base, exist_ok=True)
    return os.path.join(base, "watchlist.json")


def load_watchlist() -> List[Dict]:
    try:
        with open(_watchlist_path(), "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:                              # noqa: BLE001
        return []


def save_watchlist(items: List[Dict]) -> None:
    with open(_watchlist_path(), "w", encoding="utf-8") as f:
        json.dump(items, f, ensure_ascii=False, indent=2)


def add_to_watchlist(name: str, krs: str, domain: str = "",
                     vendors: str = "", software: str = "") -> List[Dict]:
    items = load_watchlist()
    if not any(i.get("krs") == krs for i in items):
        items.append({"name": name, "krs": krs, "domain": domain,
                      "vendors": vendors, "software": software})
        save_watchlist(items)
    return items


def remove_from_watchlist(krs: str) -> List[Dict]:
    items = [i for i in load_watchlist() if i.get("krs") != krs]
    save_watchlist(items)
    return items


# ---------------------------------------------------------------------------
# Cached batch assessment
# ---------------------------------------------------------------------------
@dataclass
class Row:
    name: str
    krs: str
    domain: str
    structural: float
    tactical: float
    probability: float
    risk_band: str
    lead_time_days: Optional[int]
    lead_driver: Optional[str]
    sector: str
    assessed_at: float
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)


# in-memory cache: krs -> (Row, timestamp)
_CACHE: Dict[str, Row] = {}
CACHE_TTL = 3600.0     # seconds; overview reuses results within the hour


def _assess_company(c: Dict, sector: str, mode: str, window: int,
                    use_live: bool) -> Row:
    """Assess one company. If use_live, hit feeds; else context/declared only."""
    try:
        ea = enrich.build_and_assess(
            krs_number=c.get("krs"),
            domain=c.get("domain") if use_live else None,
            vendor_products=[v.strip() for v in (c.get("vendors") or "").split(",") if v.strip()] or None,
            software_in_use=[s.strip() for s in (c.get("software") or "").split(",") if s.strip()] or None,
            calibration_mode=mode, window_days=window)
        a = ea.assessment
        lt = a.lead_time
        return Row(
            name=ea.company.name or c.get("name", "?"),
            krs=c.get("krs", ""), domain=c.get("domain", ""),
            structural=round(a.structural.score, 1),
            tactical=round(a.tactical.score, 1),
            probability=a.probability, risk_band=a.risk_band,
            lead_time_days=lt["lead_time_days"] if lt else None,
            lead_driver=lt["driver_name"] if lt else None,
            sector=sector, assessed_at=time.time())
    except Exception as exc:                        # noqa: BLE001
        return Row(name=c.get("name", "?"), krs=c.get("krs", ""),
                   domain=c.get("domain", ""), structural=0, tactical=0,
                   probability=0, risk_band="?", lead_time_days=None,
                   lead_driver=None, sector=sector, assessed_at=time.time(),
                   error=str(exc))


def assess_batch(companies: List[Dict], sector: str = "",
                 mode: str = "base_rate", window: int = 180,
                 use_live: bool = False, force: bool = False) -> List[Row]:
    """Assess a list of companies, using the cache unless force=True.
    Ranked by probability desc, then soonest lead time."""
    rows: List[Row] = []
    for c in companies:
        krs = c.get("krs", "")
        cached = _CACHE.get(krs)
        if (not force and cached and not cached.error
                and time.time() - cached.assessed_at < CACHE_TTL):
            rows.append(cached)
            continue
        row = _assess_company(c, sector, mode, window, use_live)
        if not row.error:
            _CACHE[krs] = row
        rows.append(row)
    rows.sort(key=lambda r: (-r.probability,
                             r.lead_time_days if r.lead_time_days is not None else 1e9))
    return rows


def sector_companies(sector_key: str, expand_bir1: bool = False) -> List[Dict]:
    """Return the company list for a sector: seed list, optionally expanded
    via GUS BIR1 (when a key is configured)."""
    sec = SECTORS.get(sector_key)
    if not sec:
        return []
    out = [{"name": s.name, "krs": s.krs, "domain": s.domain,
            "vendors": s.vendors, "software": s.software} for s in sec["seed"]]
    if expand_bir1 and os.environ.get("GUS_BIR_KEY"):
        # Best-effort: BIR1 doesn't expose a clean PKD-bulk in the public API,
        # so this is a hook for a keyed deployment to extend the list. Seed-only
        # if it returns nothing.
        try:
            hits = search.search_bir1(sec["label"].split(" (")[0])
            seen = {o["krs"] for o in out}
            for h in hits:
                if h.regon and h.regon not in seen:
                    out.append({"name": h.name, "krs": h.regon,
                                "domain": "", "vendors": "", "software": ""})
        except Exception:                          # noqa: BLE001
            pass
    return out


def assess_sector(sector_key: str, mode: str = "base_rate", window: int = 180,
                  use_live: bool = False, force: bool = False) -> Dict:
    sec = SECTORS.get(sector_key)
    if not sec:
        return {"error": f"unknown sector '{sector_key}'"}
    companies = sector_companies(sector_key)
    rows = assess_batch(companies, sector=sector_key, mode=mode,
                        window=window, use_live=use_live, force=force)
    return {"sector": sector_key, "label": sec["label"],
            "rows": [r.to_dict() for r in rows]}


def list_sectors() -> List[Dict]:
    return [{"key": k, "label": v["label"], "count": len(v["seed"])}
            for k, v in SECTORS.items()]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="CTPA portfolio / sector overview")
    p.add_argument("--sector", choices=list(SECTORS.keys()), default="banks")
    p.add_argument("--live", action="store_true", help="hit live feeds")
    args = p.parse_args()
    res = assess_sector(args.sector, use_live=args.live)
    print(f"\n{res['label']}  (ranked by breach probability)\n" + "=" * 70)
    print(f"{'company':<34}{'prob':>7}{'band':>10}{'lead':>7}")
    for r in res["rows"]:
        lt = f"{r['lead_time_days']}d" if r["lead_time_days"] else "-"
        print(f"{r['name'][:33]:<34}{r['probability']*100:6.1f}%{r['risk_band']:>10}{lt:>7}")
