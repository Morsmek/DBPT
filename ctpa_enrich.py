"""
CTPA v3.0 - Enrichment pipeline
===============================

Auto-fills CTPA v3.0 signal inputs from real external data sources, then
hands the assembled inputs to ``ctpa_engine.assess``.

Sources wired in this module
----------------------------
  1. KRS (Polish National Court Register)   -- LIVE, public, no API key.
       https://api-krs.ms.gov.pl  -> legal name, PKD/NACE sector codes,
       legal form. PKD is mapped to a NIS2 essential/important class, which
       feeds the Layer-1 "context" sub-signal and the sector base rate.
  2. CISA KEV catalog                        -- LIVE, public, no API key.
       Matched against a supplied tech-stack list to find known-exploited,
       ransomware-flagged CVEs -> Layer-2 "active_exploitation".
  3. FIRST.org EPSS                          -- LIVE, public, no API key.
       Exploitation probability for CVEs in the stack -> "active_exploitation".
  4. Shodan host/attack-surface             -- LIVE CODE, key-gated.
       Code is real; inert until SHODAN_API_KEY is provided. Maps
       internet-facing edge devices / open ports / EOL -> "attack_surface"
       and a proxy for "hygiene".

Estimate-and-flag
-----------------
Signals that cannot be pulled directly (hygiene depth, much of identity,
insider) are ESTIMATED from available proxies and flagged with provenance
``"estimated"``; an analyst can override any value. Nothing is silently
fabricated -- every signal carries a ``SignalValue`` with .source.

Country note
------------
The high-value signals (attack surface, credential exposure, KEV/EPSS) are
keyed on the org's DOMAIN/IP and are country-agnostic. The registry layer is
Poland-specific here (KRS), but the pattern generalises: swap the resolver
for another national registry (e.g. UK Companies House, US SEC EDGAR) without
touching the rest. Poland additionally yields a clean NIS2 class.

NOTE: all network calls have short timeouts and degrade gracefully. This is a
reference pipeline, not production-hardened (no retry/backoff/caching layer).
"""

from __future__ import annotations

import json
import os
import urllib.request
import urllib.parse
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import ctpa_engine as engine


# ---------------------------------------------------------------------------
# Provenance-tagged signal value
# ---------------------------------------------------------------------------
@dataclass
class SignalValue:
    value: float                 # 0-100, higher = worse
    source: str                  # "krs" | "cisa_kev" | "epss" | "shodan"
                                 #   | "estimated" | "manual" | "neutral"
    detail: str = ""

    def __repr__(self) -> str:
        return f"{self.value:.0f} ({self.source})"


# ---------------------------------------------------------------------------
# Small HTTP helper (short timeout, graceful failure)
# ---------------------------------------------------------------------------
def _get_json(url: str, timeout: int = 20) -> Optional[dict]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "CTPA/3.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception as exc:                       # noqa: BLE001
        print(f"  [warn] fetch failed: {url[:70]}... ({exc})")
        return None


# ===========================================================================
# 1. KRS (Polish National Court Register) resolver  -- LIVE, no key
# ===========================================================================
KRS_API = "https://api-krs.ms.gov.pl/api/krs/OdpisAktualny/{krs}?rejestr=P&format=json"

# PKD section (2-digit "dział") -> NIS2 mapping. NIS2 Annex I = essential
# sectors; Annex II = important. This is a pragmatic mapping of the most
# common PKD divisions; extend as needed.
#   class: "essential" | "important" | "out_of_scope"
PKD_TO_NIS2: Dict[str, Dict[str, str]] = {
    "35": {"class": "essential", "sector": "energy"},
    "36": {"class": "essential", "sector": "drinking_water"},
    "37": {"class": "essential", "sector": "waste_water"},
    "49": {"class": "essential", "sector": "transport"},
    "50": {"class": "essential", "sector": "transport"},
    "51": {"class": "essential", "sector": "transport"},
    "52": {"class": "essential", "sector": "transport"},
    "61": {"class": "essential", "sector": "digital_infrastructure"},
    "62": {"class": "important", "sector": "ict_service_management"},
    "63": {"class": "important", "sector": "digital_providers"},
    "64": {"class": "essential", "sector": "banking"},
    "65": {"class": "essential", "sector": "financial_market"},
    "66": {"class": "essential", "sector": "financial_market"},
    "86": {"class": "essential", "sector": "health"},
    "21": {"class": "essential", "sector": "health_pharma"},
    "10": {"class": "important", "sector": "food"},
    "20": {"class": "important", "sector": "chemicals"},
    "38": {"class": "important", "sector": "waste_management"},
}

# NIS2 class -> CTPA engine sector base-rate bucket + a context risk score.
# Regulatory exposure (fines up to EUR 10M / 2% turnover, board liability)
# raises the contextual risk for in-scope entities.
NIS2_TO_ENGINE = {
    "essential":   {"context_score": 75, "regulatory": "high"},
    "important":   {"context_score": 60, "regulatory": "medium"},
    "out_of_scope": {"context_score": 40, "regulatory": "low"},
}

# Map NIS2 sector to the engine's base-rate bucket where one fits.
SECTOR_TO_BASE_RATE = {
    "health": "healthcare_large", "health_pharma": "healthcare_large",
    "banking": "financial", "financial_market": "financial",
}


@dataclass
class CompanyContext:
    name: str
    krs: str
    pkd_primary: Optional[str]
    nis2_class: str
    nis2_sector: str
    engine_sector: str
    context_signal: SignalValue
    raw_ok: bool


def resolve_krs(krs_number: str) -> CompanyContext:
    """Resolve a Polish KRS number to company context + NIS2 class. LIVE."""
    krs = krs_number.zfill(10)
    data = _get_json(KRS_API.format(krs=krs))
    if not data or "odpis" not in data:
        return CompanyContext(
            name="(unresolved)", krs=krs, pkd_primary=None,
            nis2_class="out_of_scope", nis2_sector="unknown",
            engine_sector="all_orgs",
            context_signal=SignalValue(50, "neutral",
                                       "KRS lookup failed; neutral context"),
            raw_ok=False)

    dane = data["odpis"]["dane"]
    name = dane.get("dzial1", {}).get("danePodmiotu", {}).get("nazwa", "(no name)")
    pkd_block = (dane.get("dzial3", {})
                 .get("przedmiotDzialalnosci", {})
                 .get("przedmiotPrzewazajacejDzialalnosci", []))
    pkd = pkd_block[0]["kodDzial"] if pkd_block else None

    nis2 = PKD_TO_NIS2.get(pkd, {"class": "out_of_scope", "sector": "unknown"})
    eng = NIS2_TO_ENGINE[nis2["class"]]
    # Prefer a sector-specific base rate; otherwise NIS2-essential entities
    # are critical infrastructure and warrant an elevated base rate rather
    # than the all-orgs 9.3%. Map them to the large-enterprise bucket.
    engine_sector = SECTOR_TO_BASE_RATE.get(nis2["sector"])
    if engine_sector is None:
        engine_sector = ("large_enterprise"
                         if nis2["class"] == "essential" else "all_orgs")

    # DORA (in force Jan 17 2025) adds a second regulatory regime for financial
    # entities on top of NIS2: ICT third-party oversight, incident reporting,
    # resilience testing. Banking/financial-market sectors carry both -> a
    # higher contextual exposure and a flagged DORA status.
    dora = nis2["sector"] in ("banking", "financial_market")
    ctx_score = eng["context_score"]
    if dora:
        ctx_score = min(100, ctx_score + 10)
    reg = ("NIS2+DORA" if dora else "NIS2")
    ctx_sig = SignalValue(
        ctx_score, "krs",
        f"PKD {pkd} -> {reg} {nis2['class']} ({nis2['sector']}), "
        f"regulatory exposure {eng['regulatory']}"
        + ("; DORA in force (financial)" if dora else ""))

    return CompanyContext(name=name, krs=krs, pkd_primary=pkd,
                          nis2_class=nis2["class"], nis2_sector=nis2["sector"],
                          engine_sector=engine_sector, context_signal=ctx_sig,
                          raw_ok=True)


# ===========================================================================
# 2 + 3. CISA KEV + EPSS active-exploitation matcher  -- LIVE, no key
# ===========================================================================
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={cves}"

_kev_cache: Optional[dict] = None


def _load_kev() -> dict:
    global _kev_cache
    if _kev_cache is None:
        _kev_cache = _get_json(KEV_URL, timeout=30) or {"vulnerabilities": []}
    return _kev_cache


def kev_matches_for_vendors(vendor_products: List[str]) -> Dict:
    """Find KEV entries whose vendor/product matches the org's detected tech.
    `vendor_products` is a list of lowercase substrings, e.g.
    ['citrix','ivanti','fortinet']. LIVE."""
    kev = _load_kev()
    matches, ransomware = [], 0
    for v in kev.get("vulnerabilities", []):
        hay = f"{v.get('vendorProject','')} {v.get('product','')}".lower()
        if any(vp in hay for vp in vendor_products):
            is_rw = v.get("knownRansomwareCampaignUse", "").lower() == "known"
            matches.append({"cve": v["cveID"], "product": v["product"].strip(),
                            "ransomware": is_rw})
            if is_rw:
                ransomware += 1
    return {"kev_matches": matches, "ransomware_flagged": ransomware,
            "match_count": len(matches)}


def epss_scores(cves: List[str]) -> Dict[str, float]:
    """EPSS exploitation probabilities for a list of CVEs. LIVE."""
    if not cves:
        return {}
    out: Dict[str, float] = {}
    # batch in chunks to keep URLs short
    for i in range(0, len(cves), 50):
        chunk = cves[i:i + 50]
        data = _get_json(EPSS_URL.format(cves=",".join(chunk)))
        if data:
            for row in data.get("data", []):
                out[row["cve"]] = float(row["epss"])
    return out


def active_exploitation_signal(vendor_products: List[str],
                               extra_cves: Optional[List[str]] = None
                               ) -> SignalValue:
    """Compose the Layer-2 active-exploitation score from KEV + EPSS. LIVE."""
    kev = kev_matches_for_vendors(vendor_products)
    matched_cves = [m["cve"] for m in kev["kev_matches"]] + (extra_cves or [])
    epss = epss_scores(matched_cves) if matched_cves else {}
    score = engine.exploitation_score_from_feed(
        {"ransomware_flagged": kev["ransomware_flagged"]},
        {k: v for k, v in epss.items()})
    high_epss = sum(1 for v in epss.values() if v >= 0.5)
    detail = (f"{kev['match_count']} KEV match(es), "
              f"{kev['ransomware_flagged']} ransomware-flagged, "
              f"{high_epss} EPSS>=0.5")
    return SignalValue(score, "cisa_kev+epss", detail)


# ===========================================================================
# 4. Shodan attack surface  -- LIVE CODE, key-gated
# ===========================================================================
SHODAN_HOST = "https://api.shodan.io/shodan/host/search?key={key}&query={q}"
EOL_MARKERS = ["windows server 2008", "windows server 2012", "php/5",
               "openssl/1.0", "apache/2.2", "exchange server 2013"]
RISKY_PORTS = {3389, 445, 23, 21, 3306, 5432, 1433, 5900, 6379, 9200}


def shodan_attack_surface(domain: str,
                          api_key: Optional[str] = None
                          ) -> Optional[Dict]:
    """Query Shodan for internet-facing services on a domain. LIVE CODE;
    returns None (and the caller falls back to estimate) if no key."""
    key = api_key or os.environ.get("SHODAN_API_KEY")
    if not key:
        return None
    q = urllib.parse.quote(f"hostname:{domain}")
    data = _get_json(SHODAN_HOST.format(key=key, q=q), timeout=25)
    if not data:
        return None
    open_risky = 0
    eol = 0
    edge_appliances = []
    for m in data.get("matches", []):
        if m.get("port") in RISKY_PORTS:
            open_risky += 1
        banner = (m.get("data", "") + " " + str(m.get("product", ""))).lower()
        if any(x in banner for x in EOL_MARKERS):
            eol += 1
        for vendor in ("citrix", "ivanti", "fortinet", "pulse", "sonicwall"):
            if vendor in banner:
                edge_appliances.append(vendor)
    return {"total": data.get("total", 0), "open_high_risk_ports": open_risky,
            "eol_software": eol, "edge_appliances": sorted(set(edge_appliances))}


def attack_surface_signal(domain: str,
                          api_key: Optional[str] = None
                          ) -> SignalValue:
    raw = shodan_attack_surface(domain, api_key)
    if raw is None:
        # estimate-and-flag: no scan available -> neutral, flagged
        return SignalValue(50, "estimated",
                           "Shodan key not set; neutral placeholder, override")
    score = min(100.0, 12 * raw["open_high_risk_ports"]
                + 15 * raw["eol_software"]
                + 20 * len(raw["edge_appliances"]))
    return SignalValue(score, "shodan",
                       f"{raw['open_high_risk_ports']} risky ports, "
                       f"{raw['eol_software']} EOL, "
                       f"edge: {raw['edge_appliances'] or 'none'}")


# ===========================================================================
# Estimate-and-flag for the rest
# ===========================================================================
def hygiene_estimate(attack: SignalValue) -> SignalValue:
    """Proxy: in the absence of a patch-cadence feed, estimate hygiene from
    attack-surface posture (correlated in practice) and flag as estimated."""
    if attack.source == "shodan":
        return SignalValue(min(100.0, attack.value * 0.8 + 10), "estimated",
                           "proxy from Shodan attack surface; override if known")
    return SignalValue(50, "estimated", "no hygiene feed; neutral, override")


# ---------------------------------------------------------------------------
# HudsonRock Cavalier infostealer feed -- LIVE, free, no key
# ---------------------------------------------------------------------------
# Free OSINT endpoint over a 30M+ compromised-machine database (updated daily).
# Returns counts of compromised corporate ("employees") and customer ("users")
# machines tied to a domain, plus the most recent compromise date. This is the
# single best *leading* indicator for breach risk.
HUDSONROCK_URL = ("https://cavalier.hudsonrock.com/api/json/v2/"
                  "osint-tools/search-by-domain?domain={domain}")


def fetch_credential_exposure(domain: str) -> Optional[Dict]:
    """Query HudsonRock's free Cavalier API for infostealer exposure. LIVE."""
    data = _get_json(HUDSONROCK_URL.format(domain=domain), timeout=25)
    if not data:
        return None
    return {
        "employees_compromised": data.get("employees", 0),
        "users_compromised": data.get("users", 0),
        "total": data.get("total", 0),
        "last_employee_compromised": data.get("last_employee_compromised"),
        "stealer_families": (data.get("stealerFamilies") or {}).get("total", 0),
    }


def _recency_factor(iso_date: Optional[str]) -> float:
    """1.0 if a compromise occurred within ~90 days, decaying to ~0.3 if old.
    Fresh exposure is what actually precedes breaches."""
    if not iso_date:
        return 0.6
    try:
        from datetime import datetime, timezone
        d = datetime.fromisoformat(iso_date.replace("Z", "+00:00"))
        days = (datetime.now(timezone.utc) - d).days
        if days <= 90:
            return 1.0
        if days <= 365:
            return 0.7
        return 0.3
    except Exception:                              # noqa: BLE001
        return 0.6


def credential_exposure_signal(domain: Optional[str]) -> SignalValue:
    """Compose the Layer-2 credential-exposure score from HudsonRock. LIVE.
    Falls back to a flagged estimate if no domain or the feed is unreachable."""
    if not domain:
        return credential_estimate("no domain supplied")
    raw = fetch_credential_exposure(domain)
    if raw is None:
        return credential_estimate("HudsonRock unreachable")
    emp = raw["employees_compromised"]
    last = raw["last_employee_compromised"]
    # HudsonRock returns a 1970 epoch sentinel when there is no corporate
    # compromise; treat that (and any zero-emp case) as "no recent corp data".
    if not emp or (last and last.startswith("1970")):
        last_str = "none on record"
        recency = 1.0
    else:
        last_str = last or "n/a"
        recency = _recency_factor(last)
    # Compromised *corporate* machines are the high-signal part. Even a handful
    # is meaningful; scale steeply then saturate, weighted by recency.
    base = min(100.0, 12 * (emp ** 0.6)) if emp else 0.0
    score = round(base * recency, 1)
    detail = (f"{emp} corporate + {raw['users_compromised']} user machines in "
              f"stealer logs; last corp compromise: {last_str}")
    return SignalValue(score, "hudsonrock", detail)


def credential_estimate(reason: str = "") -> SignalValue:
    """Fallback when the infostealer feed can't be used. Flag clearly --
    this is the single highest-value Layer-2 signal."""
    tail = f" ({reason})" if reason else ""
    return SignalValue(50, "estimated",
                       "infostealer feed unavailable" + tail +
                       "; set manually or supply a domain")


# ---------------------------------------------------------------------------
# v3.1 signals from the EU-financial pre-breach pattern analysis (2021-2026)
# ---------------------------------------------------------------------------

# The Cl0p serial mass-exploit set: managed file-transfer / ERP / cloud-DB
# platforms repeatedly used as the pre-breach vector against EU banks.
CLOP_TARGET_SOFTWARE = [
    "moveit", "goanywhere", "accellion", "cleo", "oracle e-business",
    "oracle ebs", "snowflake", "ws_ftp", "fortra", "filezilla",
]


def vendor_software_exposure_signal(vendor_products: Optional[List[str]],
                                    software_in_use: Optional[List[str]] = None
                                    ) -> SignalValue:
    """File-transfer/ERP vendor exposure (Cl0p target set). LIVE via KEV match
    plus any analyst-declared software. The clearest EU-financial pre-breach
    pattern: 63% of successful attacks via suppliers; every Cl0p campaign hit
    MFT/ERP software at a shared vendor."""
    declared = [s.lower() for s in (software_in_use or [])]
    hits = {t for t in CLOP_TARGET_SOFTWARE
            if any(t in d for d in declared)}

    # Also check live CISA KEV: is any Cl0p-target platform currently a
    # known-exploited, ransomware-flagged CVE? (Raises everyone's exposure.)
    kev_hot = []
    try:
        kev = kev_matches_for_vendors(CLOP_TARGET_SOFTWARE)
        if kev.get("ransomware_flagged"):
            kev_hot = [m["product"] for m in kev["kev_matches"]
                       if m.get("ransomware")][:5]
    except Exception:                              # noqa: BLE001
        pass

    if hits:
        # Org/vendor confirmed running a target platform -> high exposure,
        # amplified if that platform is under active KEV ransomware exploitation.
        score = 85.0 if kev_hot else 70.0
        detail = (f"runs Cl0p-target software: {', '.join(sorted(hits))}"
                  + (f"; active KEV ransomware exploitation seen" if kev_hot else ""))
        return SignalValue(score, "kev+declared", detail)
    if kev_hot:
        # No declared use, but the target set is being actively exploited now;
        # modest baseline uplift for the sector.
        return SignalValue(45.0, "cisa_kev",
                           f"Cl0p-target platforms under active exploitation: "
                           f"{', '.join(kev_hot[:3])}; confirm vendor stack")
    return SignalValue(40.0, "estimated",
                       "no declared file-transfer/ERP vendor; supply vendor "
                       "software list to refine (MOVEit/GoAnywhere/Cleo/Oracle EBS)")


def geopolitical_ddos_signal(sector: str,
                             geo_flag: Optional[bool] = None) -> SignalValue:
    """Hacktivist DDoS trigger (NoName057/Killnet). STUB feed: real impl would
    poll their Telegram channels for named targets after EU/NATO events.
    `geo_flag` lets an analyst/CI set an active-campaign state. Lead time 24-72h."""
    if geo_flag is True:
        return SignalValue(80, "telegram(stub)",
                           "active hacktivist campaign naming sector/region "
                           "(24-72h DDoS window)")
    if geo_flag is False:
        return SignalValue(15, "telegram(stub)", "no active campaign flagged")
    # Default: financial entities in EU carry a modest standing DDoS risk.
    base = 35 if sector in ("financial",) else 25
    return SignalValue(base, "estimated",
                       "no live Telegram feed; baseline standing risk "
                       "(wire NoName057/Killnet monitoring to activate)")


def peer_vendor_cluster_signal(cluster_flag: Optional[bool] = None) -> SignalValue:
    """Peer/shared-vendor breach cluster. STUB feed: real impl would watch
    GDPR/DORA breach notifications + news for peer disclosures at a shared
    vendor. Lead time days-weeks."""
    if cluster_flag is True:
        return SignalValue(85, "disclosure(stub)",
                           "peer institution(s) disclosed breach at a shared "
                           "vendor; follow-on exposure likely (days-weeks)")
    if cluster_flag is False:
        return SignalValue(15, "disclosure(stub)", "no active peer cluster")
    return SignalValue(35, "estimated",
                       "no peer-disclosure feed; baseline (wire GDPR/DORA "
                       "notification + news monitoring to activate)")


# ===========================================================================
# Assemble inputs and run the engine
# ===========================================================================
@dataclass
class EnrichedAssessment:
    company: CompanyContext
    signals: Dict[str, SignalValue]
    assessment: object              # engine.Assessment
    overrides: Dict[str, float] = field(default_factory=dict)


def build_and_assess(krs_number: Optional[str] = None,
                     domain: Optional[str] = None,
                     vendor_products: Optional[List[str]] = None,
                     extra_cves: Optional[List[str]] = None,
                     shodan_key: Optional[str] = None,
                     overrides: Optional[Dict[str, float]] = None,
                     software_in_use: Optional[List[str]] = None,
                     geo_flag: Optional[bool] = None,
                     cluster_flag: Optional[bool] = None,
                     calibration_mode: str = "base_rate",
                     window_days: int = engine.DEFAULT_WINDOW_DAYS
                     ) -> EnrichedAssessment:
    """Run the full pipeline. Any signal in `overrides` (by engine key)
    replaces the auto-derived value and is tagged as a manual override."""
    overrides = overrides or {}

    # --- context (KRS) ---
    if krs_number:
        ctx = resolve_krs(krs_number)
    else:
        ctx = CompanyContext("(no KRS)", "", None, "out_of_scope", "unknown",
                             "all_orgs",
                             SignalValue(50, "neutral", "no KRS supplied"),
                             False)

    # --- signals ---
    sig: Dict[str, SignalValue] = {}
    sig["context"] = ctx.context_signal
    sig["attack_surface"] = (attack_surface_signal(domain, shodan_key)
                             if domain else
                             SignalValue(50, "estimated", "no domain supplied"))
    sig["hygiene"] = hygiene_estimate(sig["attack_surface"])
    sig["supply_chain"] = SignalValue(50, "estimated",
                                      "no vendor-dependency feed; override")
    sig["vendor_software_exposure"] = vendor_software_exposure_signal(
        vendor_products, software_in_use)
    sig["active_exploitation"] = (active_exploitation_signal(vendor_products,
                                                             extra_cves)
                                  if vendor_products else
                                  SignalValue(50, "estimated",
                                              "no tech stack supplied"))
    sig["credential_exposure"] = credential_exposure_signal(domain)
    sig["targeting_signal"] = SignalValue(50, "estimated",
                                          "no dark-web feed; override")
    sig["geopolitical_ddos"] = geopolitical_ddos_signal(ctx.engine_sector,
                                                        geo_flag)
    sig["peer_vendor_cluster"] = peer_vendor_cluster_signal(cluster_flag)

    # --- apply overrides ---
    for k, v in overrides.items():
        sig[k] = SignalValue(float(v), "manual", "analyst override")

    structural_inputs = {k: sig[k].value for k in
                         ("attack_surface", "hygiene", "supply_chain",
                          "vendor_software_exposure", "context")}
    tactical_inputs = {k: sig[k].value for k in
                       ("credential_exposure", "active_exploitation",
                        "targeting_signal", "geopolitical_ddos",
                        "peer_vendor_cluster")}

    a = engine.assess(structural_inputs, tactical_inputs,
                      sector=ctx.engine_sector,
                      calibration_mode=calibration_mode,
                      window_days=window_days)

    return EnrichedAssessment(company=ctx, signals=sig, assessment=a,
                              overrides=overrides)


def feed_status(shodan_key: Optional[str] = None) -> Dict[str, Dict]:
    """Live-check each external feed and report real status for the UI panel.
    status: 'live' (working now) | 'needs_key' | 'down'. Fast, low timeouts."""
    out: Dict[str, Dict] = {}

    # CISA KEV (public)
    kev = _get_json(
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json", timeout=15)
    out["cisa_kev"] = {
        "label": "CISA KEV catalog",
        "status": "live" if kev and kev.get("vulnerabilities") else "down",
        "detail": (f"{kev.get('count')} known-exploited CVEs"
                   if kev else "unreachable"),
        "needs_key": False,
    }

    # FIRST.org EPSS (public)
    epss = _get_json(
        "https://api.first.org/data/v1/epss?cve=CVE-2025-5777", timeout=12)
    out["epss"] = {
        "label": "FIRST.org EPSS",
        "status": "live" if epss and epss.get("data") else "down",
        "detail": "exploitation-probability API" if epss else "unreachable",
        "needs_key": False,
    }

    # HudsonRock infostealer (free, no key)
    hr = fetch_credential_exposure("tesla.com")   # canary domain
    out["hudsonrock"] = {
        "label": "Stealer-log / dark-web (HudsonRock Cavalier)",
        "status": "live" if hr is not None else "down",
        "detail": ("infostealer exposure by domain (free)"
                   if hr is not None else "unreachable"),
        "needs_key": False,
    }

    # Shodan (key-gated)
    key = shodan_key or os.environ.get("SHODAN_API_KEY")
    out["shodan"] = {
        "label": "Shodan / Censys attack surface",
        "status": "live" if key else "needs_key",
        "detail": ("API key configured" if key
                   else "set SHODAN_API_KEY to enable"),
        "needs_key": True,
    }

    # GUS REGON BIR1 — full national company search (key-gated)
    try:
        import ctpa_search as _search
        b = _search.bir1_status()
        out["bir1"] = {
            "label": "GUS REGON — full Polish company search",
            "status": "live" if b["ok"] else ("needs_key" if not b["configured"] else "down"),
            "detail": b["detail"],
            "needs_key": True,
        }
    except Exception as exc:                        # noqa: BLE001
        out["bir1"] = {"label": "GUS REGON — full Polish company search",
                       "status": "down", "detail": str(exc), "needs_key": True}

    # v3.1 stub feeds (no public no-key source; analyst/CI flag drives them)
    out["hacktivist_ddos"] = {
        "label": "Hacktivist DDoS monitoring (NoName057/Killnet Telegram)",
        "status": "needs_key",
        "detail": "wire Telegram channel monitoring; analyst can flag manually",
        "needs_key": True,
    }
    out["peer_disclosure"] = {
        "label": "Peer / shared-vendor breach cluster (GDPR/DORA notices)",
        "status": "needs_key",
        "detail": "wire breach-notification + news monitoring; flag manually",
        "needs_key": True,
    }
    return out


def print_enriched(ea: EnrichedAssessment) -> None:
    c = ea.company
    print("=" * 74)
    print(f"  {c.name}")
    if c.raw_ok:
        print(f"  KRS {c.krs} · PKD {c.pkd_primary} · NIS2 {c.nis2_class} "
              f"({c.nis2_sector}) · engine sector '{c.engine_sector}'")
    print("=" * 74)
    print("  Signal inputs (value / source):")
    for k, s in ea.signals.items():
        print(f"    {k:<22} {s.value:5.0f}  [{s.source}]  {s.detail}")
    print()
    print(ea.assessment.summary())


# ===========================================================================
# CLI / demo
# ===========================================================================
if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="CTPA v3.0 enrichment pipeline")
    p.add_argument("--krs", help="Polish KRS number (e.g. 0000010681)")
    p.add_argument("--domain", help="company domain for attack-surface scan")
    p.add_argument("--vendors", help="comma-list of edge vendors in stack "
                                     "(e.g. citrix,ivanti)")
    p.add_argument("--mode", choices=["base_rate", "logistic"],
                   default="base_rate")
    p.add_argument("--demo", action="store_true")
    args = p.parse_args()

    if args.demo or not (args.krs or args.domain or args.vendors):
        # Demo: Orange Polska context (LIVE KRS) + a Citrix/Ivanti stack
        # (LIVE KEV+EPSS). Shodan stays estimated (no key in demo).
        print("DEMO: live KRS + live CISA KEV/EPSS; Shodan & creds estimated\n")
        ea = build_and_assess(krs_number="0000010681",
                              vendor_products=["citrix", "ivanti"],
                              extra_cves=["CVE-2025-5777"],
                              calibration_mode="base_rate")
        print_enriched(ea)
    else:
        vendors = args.vendors.split(",") if args.vendors else None
        ea = build_and_assess(krs_number=args.krs, domain=args.domain,
                              vendor_products=vendors,
                              calibration_mode=args.mode)
        print_enriched(ea)
