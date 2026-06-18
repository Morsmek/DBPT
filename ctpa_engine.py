"""
CTPA v3.0 - Cyber Threat & Predictive Assessment scoring engine
================================================================

A two-layer, research-backed cyber breach-risk scoring methodology.

    Layer 1  Structural Risk Score (0-100, slow-moving, ~monthly)
             Externally observable security posture.
    Layer 2  Tactical Trigger Score (0-100, fast-moving, daily)
             Credential/infostealer exposure, active exploitation,
             targeting signal. Acts as a probability *uplift*, NOT
             a multiplier bolted onto an additive composite.

    Fusion   A calibrated probability (with band) of a reportable
             breach within a stated window (default 180 days),
             expressed alongside relative-risk context.

Two calibration modes are provided and are user-selectable:

    "base_rate"  Anchor to a documented annual base rate and apply
                 relative-risk multipliers derived from the two layers.
                 Honest and defensible (Bitsight / Black Kite style).
    "logistic"   A transparent logistic regression over the layer
                 sub-scores (EPSS-style). Coefficients are ILLUSTRATIVE
                 until out-of-sample validation; clearly flagged.

Design discipline (per the v3.0 research brief):
  * Few, named, individually explainable weights (EPSS parsimony).
  * Every signal labelled externally-observable vs internal-telemetry.
  * No headline "accuracy" number. Output is a calibrated probability
    plus relative-risk separation; validation framed as retrospective /
    illustrative with out-of-sample validation pending.

All numeric constants that are not arithmetic identities are tagged with
their source in comments. Vendor relative-risk multiples are directional,
not independently audited (see SOURCES at bottom).

Author: CTPA project.  Status: working reference implementation.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Base rates (documented annual probability of a significant cyber event)
# ---------------------------------------------------------------------------
# Cyentia IRIS 2025: ~9.3% annual probability any org suffers a significant
#   cyber event (verify against final published PDF before formal citation).
# Cyentia IRIS 2020: ~25% of Fortune 1000 suffer a loss event per year.
# Healthcare large-breach counts (HHS OCR) imply an elevated base rate for
#   large healthcare orgs; financial sector own-domain breach ~7-8% (EU,
#   SecurityScorecard) though third-party involvement is far higher.
BASE_RATES_ANNUAL: Dict[str, float] = {
    "all_orgs": 0.093,        # Cyentia IRIS 2025
    "large_enterprise": 0.25,  # Cyentia IRIS 2020, Fortune 1000
    "healthcare_large": 0.18,  # elevated; HHS OCR large-breach volume
    "financial": 0.12,         # own-domain; SecurityScorecard EU 7-8% + buffer
}

DEFAULT_WINDOW_DAYS = 180


def _annual_to_window(p_annual: float, window_days: int) -> float:
    """Convert an annual probability to a window probability assuming a
    constant hazard rate.  p_window = 1 - (1 - p_annual)^(window/365)."""
    if not 0.0 <= p_annual < 1.0:
        raise ValueError("annual probability must be in [0, 1)")
    return 1.0 - (1.0 - p_annual) ** (window_days / 365.0)


def _clamp(x: float, lo: float = 0.0, hi: float = 100.0) -> float:
    return max(lo, min(hi, x))


# ---------------------------------------------------------------------------
# Signal definitions
# ---------------------------------------------------------------------------
# Each signal: a 0-100 score where HIGHER = WORSE (more risk). Weights are
# named and sum to 1.0 within each layer. "obs" flags external observability.
# ---------------------------------------------------------------------------

@dataclass
class Signal:
    key: str
    name: str
    weight: float
    obs: str            # "external" | "partial" | "internal"
    note: str = ""
    # Documented lead time (days) between this signal firing and a breach,
    # from the European-financial pre-breach pattern analysis (2021-2026).
    # Smaller = the breach tends to follow sooner once the signal is hot.
    # None for slow structural posture signals (no discrete "fire" event).
    lead_time_days: Optional[int] = None


# --- Layer 1: Structural Risk (slow, externally observable posture) --------
# v3.1: split supply-chain into generic third-party exposure + a distinct
# file-transfer/ERP "Cl0p target set" sub-signal -- the single clearest pattern
# in the 2021-2026 EU-financial analysis (63% of successful attacks via
# suppliers; every Cl0p campaign hit MFT/ERP software at a shared vendor).
STRUCTURAL_SIGNALS: List[Signal] = [
    Signal("attack_surface", "External Attack Surface & Edge Exposure", 0.34,
           "external",
           "Internet-facing VPN/edge appliances, EOL software, open ports, "
           "unsafe services, expired certs. Strongest validated hygiene "
           "predictor (RiskRecon 'unsafe network services'; DBIR edge 8x rise)."),
    Signal("hygiene", "Security Hygiene", 0.26, "external",
           "Patching cadence, misconfiguration density on high-value assets. "
           "Bitsight 'B' patch grade = 2.8x breach likelihood of 'A'."),
    Signal("supply_chain", "Supply-Chain / Third-Party Exposure", 0.15,
           "external",
           "Vendor concentration, fourth-party mapping. 30% of breaches "
           "third-party related (DBIR 2025); 63% of EU-financial successful "
           "attacks via suppliers (ENISA 2025)."),
    Signal("vendor_software_exposure",
           "File-Transfer / ERP Vendor Exposure (Cl0p target set)", 0.15,
           "external",
           "Org or its vendors run managed file-transfer / ERP software in the "
           "serial mass-exploit set: MOVEit, GoAnywhere, Accellion, Cleo, "
           "Oracle EBS, Snowflake-without-MFA. Cl0p's repeated pre-breach "
           "vector against EU banks (MOVEit/Majorel 2023, Oracle EBS 2025)."),
    Signal("context", "Intrinsic / Contextual Risk", 0.10, "external",
           "Sector, size, geography, NIS2 + DORA regulatory class. "
           "Firmographics alone explain <5% of variance, so weighted modestly."),
]

# --- Layer 2: Tactical Trigger (fast, leading indicators) ------------------
# v3.1: targeting split into dark-web/IAB targeting, geopolitical DDoS, and
# peer/shared-vendor breach cluster -- each with a documented lead time.
TACTICAL_SIGNALS: List[Signal] = [
    Signal("credential_exposure", "Credential & Infostealer Exposure", 0.40,
           "external",
           "Corporate creds in stealer logs / dark-web markets, session-token "
           "/ OAuth exposure. Best leading indicator: 54% of ransomware "
           "victims pre-exposed (DBIR 2025); Santander/Snowflake 2024 exemplar.",
           lead_time_days=21),       # credential-based: days-weeks
    Signal("active_exploitation", "Active Exploitation Pressure", 0.30,
           "external",
           "Org's edge tech matches a CISA-KEV ransomware-flagged CVE; "
           "EPSS-high CVEs in the stack. File-transfer zero-day window is "
           "near-zero and shrinking with AI-assisted exploitation (ECB 2026).",
           lead_time_days=3),        # zero-day mass-exploit: days
    Signal("targeting_signal", "Dark-Web / IAB Targeting", 0.15, "external",
           "Dark-web blackmarket listings, IAB auction posts naming the org/"
           "sector/vendor. Blackmarket activity peaks 3-4 months pre-disclosure; "
           "IAB posts give a 2-6 week warning window.",
           lead_time_days=28),       # IAB / dark-web: 2-6 weeks
    Signal("geopolitical_ddos", "Geopolitical / Hacktivist DDoS Trigger", 0.08,
           "external",
           "Pro-Russian groups (NoName057(16), Killnet) pre-announce DDoS on "
           "Telegram after EU/NATO events; attack follows in 24-72h. Mostly "
           "availability/disruption rather than data loss, hence modest weight.",
           lead_time_days=2),        # 24-72h
    Signal("peer_vendor_cluster", "Peer / Shared-Vendor Breach Cluster", 0.07,
           "external",
           "Peer institutions disclosing breaches at a shared vendor predicts "
           "follow-on exposure within days-weeks (MOVEit cluster: Deutsche/"
           "Postbank -> ING/Commerzbank/Comdirect within days).",
           lead_time_days=10),       # days-weeks
]

# Optional internal-telemetry add-on (clearly labelled, NOT in core score).
INTERNAL_ADDON_SIGNALS: List[Signal] = [
    Signal("identity_surface", "Identity Attack Surface", 0.5, "partial",
           "SaaS sprawl, OAuth apps, MFA posture, AiTM exposure. Partially "
           "observable; much requires internal telemetry."),
    Signal("insider_threat", "Insider Threat Indicators", 0.5, "internal",
           "Requires internal telemetry. Optional add-on only."),
]


def _validate_weights(signals: List[Signal], label: str) -> None:
    total = sum(s.weight for s in signals)
    if abs(total - 1.0) > 1e-9:
        raise ValueError(f"{label} weights sum to {total}, expected 1.0")


_validate_weights(STRUCTURAL_SIGNALS, "structural")
_validate_weights(TACTICAL_SIGNALS, "tactical")


# ---------------------------------------------------------------------------
# Core scoring
# ---------------------------------------------------------------------------

@dataclass
class LayerResult:
    score: float                       # 0-100, higher = worse
    contributions: Dict[str, float]    # weighted contribution per signal
    missing: List[str] = field(default_factory=list)


# Dominant tactical triggers: when one of these is very hot it should drive
# the layer, not be averaged away by neutral/low siblings. These are the
# documented "a single signal precedes the breach" cases (active exploitation,
# fresh credential exposure, peer/shared-vendor cluster).
DOMINANT_TRIGGERS = {"active_exploitation", "credential_exposure",
                     "peer_vendor_cluster"}
TRIGGER_HOT_LEVEL = 80.0     # a dominant trigger at/above this engages the floor
TRIGGER_FLOOR_FRACTION = 0.75  # layer score floored to this fraction of the
                               # hottest dominant trigger


def _score_layer(signals: List[Signal],
                 inputs: Dict[str, float],
                 apply_trigger_floor: bool = False) -> LayerResult:
    """Weighted sum of provided 0-100 signal scores. Missing signals are
    treated as the population-neutral midpoint (50) and recorded, so the
    score degrades gracefully rather than silently dropping a dimension.

    If apply_trigger_floor (tactical layer), a very hot dominant trigger
    floors the layer score so a single strong leading indicator is not
    averaged away -- reflecting that these signals individually precede
    breaches (EU-financial pre-breach pattern analysis)."""
    contributions: Dict[str, float] = {}
    missing: List[str] = []
    score = 0.0
    hottest_trigger = 0.0
    for s in signals:
        if s.key in inputs and inputs[s.key] is not None:
            v = _clamp(float(inputs[s.key]))
        else:
            v = 50.0
            missing.append(s.key)
        c = v * s.weight
        contributions[s.key] = c
        score += c
        if s.key in DOMINANT_TRIGGERS and v >= TRIGGER_HOT_LEVEL:
            hottest_trigger = max(hottest_trigger, v)

    final = score
    if apply_trigger_floor and hottest_trigger >= TRIGGER_HOT_LEVEL:
        final = max(score, hottest_trigger * TRIGGER_FLOOR_FRACTION)

    return LayerResult(score=_clamp(final), contributions=contributions,
                       missing=missing)


# ---------------------------------------------------------------------------
# Calibration mode A: base-rate anchored
# ---------------------------------------------------------------------------
# Map each layer's 0-100 score to a relative-risk multiple via a monotonic
# curve anchored on documented vendor separations:
#   Structural: low-posture orgs ~5x more likely than high-posture
#       (Bitsight rating <500 vs 700+); SecurityScorecard F vs A = 13.8x.
#       We use a conservative ~5x span across the structural range.
#   Tactical: Black Kite RSI>0.8 = 96x vs RSI<0.2 (strong separation,
#       high selectivity). We use a steeper span but cap it, since the
#       tactical layer is a fast uplift, not the whole story.
# These multiples are DIRECTIONAL (vendor-reported), not audited.

# v3.1 recalibration: widened so genuinely high-risk profiles separate into
# High/Critical rather than clustering near the base rate. Still conservative
# vs documented separations (Black Kite RSI 96x; SecurityScorecard F 13.8x).
STRUCTURAL_RR_SPAN = 9.0    # max/min relative risk across structural range
TACTICAL_RR_SPAN = 20.0     # capped tactical uplift span


def _rr_from_score(score: float, span: float) -> float:
    """Map a 0-100 risk score to a relative-risk multiple in
    [1/sqrt(span), sqrt(span)] centred (geometric) at 1.0, so the
    population midpoint (50) is neutral. Exponential/log-linear curve."""
    centered = (score - 50.0) / 50.0          # -1 .. +1
    half = math.log(span) / 2.0
    return math.exp(centered * half)


def calibrate_base_rate(structural: float,
                        tactical: float,
                        sector: str = "all_orgs",
                        window_days: int = DEFAULT_WINDOW_DAYS
                        ) -> Dict[str, float]:
    base_annual = BASE_RATES_ANNUAL.get(sector, BASE_RATES_ANNUAL["all_orgs"])
    base_window = _annual_to_window(base_annual, window_days)

    rr_structural = _rr_from_score(structural, STRUCTURAL_RR_SPAN)
    rr_tactical = _rr_from_score(tactical, TACTICAL_RR_SPAN)
    rr_total = rr_structural * rr_tactical

    p = base_window * rr_total
    p = min(p, 0.95)   # cap; no model should assert near-certainty

    return {
        "probability": p,
        "base_window": base_window,
        "rr_structural": rr_structural,
        "rr_tactical": rr_tactical,
        "rr_total": rr_total,
    }


# ---------------------------------------------------------------------------
# Calibration mode B: logistic (EPSS-style, transparent)
# ---------------------------------------------------------------------------
# logit(p) = b0 + b_struct * z_struct + b_tact * z_tact
# z_* are layer scores centred/scaled to roughly [-1, +1].
# Intercept b0 is set so that a neutral org (both layers = 50) reproduces
# the sector base-rate window probability -> keeps the two modes comparable.
# Coefficients are ILLUSTRATIVE pending out-of-sample validation.

LOGIT_B_STRUCT = 2.2   # illustrative (v3.1: raised with RR spans)
LOGIT_B_TACT = 3.0     # illustrative; tactical (leading) weighted higher


def _logit(p: float) -> float:
    return math.log(p / (1.0 - p))


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


def calibrate_logistic(structural: float,
                       tactical: float,
                       sector: str = "all_orgs",
                       window_days: int = DEFAULT_WINDOW_DAYS
                       ) -> Dict[str, float]:
    base_annual = BASE_RATES_ANNUAL.get(sector, BASE_RATES_ANNUAL["all_orgs"])
    base_window = _annual_to_window(base_annual, window_days)
    b0 = _logit(base_window)   # neutral org reproduces base rate

    z_struct = (structural - 50.0) / 50.0
    z_tact = (tactical - 50.0) / 50.0

    logit_p = b0 + LOGIT_B_STRUCT * z_struct + LOGIT_B_TACT * z_tact
    p = min(_sigmoid(logit_p), 0.95)

    return {
        "probability": p,
        "base_window": base_window,
        "intercept": b0,
        "z_structural": z_struct,
        "z_tactical": z_tact,
        "logit": logit_p,
    }


# ---------------------------------------------------------------------------
# Risk banding (for triage / confusion-matrix mapping)
# ---------------------------------------------------------------------------
# A SINGLE explicit classification threshold. Every case maps deterministically
# to a band, so validation cases map cleanly to TP/FP/TN/FN. The threshold is
# stated, not hidden -- this resolves the v2 "Truist could be both" ambiguity.
CLASSIFICATION_THRESHOLD = 0.30   # P(breach in window) above this => "High"


def band(probability: float) -> str:
    if probability >= 0.50:
        return "Critical"
    if probability >= CLASSIFICATION_THRESHOLD:
        return "High"
    if probability >= 0.12:
        return "Elevated"
    return "Low"


def classify(probability: float) -> str:
    """Binary positive/negative against the stated threshold."""
    return "positive" if probability >= CLASSIFICATION_THRESHOLD else "negative"


# ---------------------------------------------------------------------------
# Lead-time estimate ("how soon", not just "how likely")
# ---------------------------------------------------------------------------
# Each tactical signal carries a documented lead time. The expected time-to-
# breach is driven by whichever *elevated* tactical signal has the SHORTEST
# lead time -- the soonest credible threat. A signal counts as "hot" above
# this activation level.
HOT_SIGNAL_LEVEL = 60.0


def estimate_lead_time(tactical_inputs: Dict[str, float]) -> Optional[Dict]:
    """Return the soonest credible lead time among hot tactical signals.
    None if no tactical signal is elevated."""
    candidates = []
    for s in TACTICAL_SIGNALS:
        if s.lead_time_days is None:
            continue
        val = tactical_inputs.get(s.key)
        if val is not None and val >= HOT_SIGNAL_LEVEL:
            candidates.append((s.lead_time_days, s.key, s.name))
    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0])
    days, key, name = candidates[0]
    return {"lead_time_days": days, "driver_key": key, "driver_name": name}


def _humanize_days(days: int) -> str:
    if days <= 3:
        return "hours-days"
    if days <= 14:
        return "days-2 weeks"
    if days <= 35:
        return "2-6 weeks"
    return "1-3 months"


# ---------------------------------------------------------------------------
# Top-level assessment
# ---------------------------------------------------------------------------

@dataclass
class Assessment:
    structural: LayerResult
    tactical: LayerResult
    probability: float
    probability_band_low: float
    probability_band_high: float
    risk_band: str
    calibration_mode: str
    sector: str
    window_days: int
    rr_vs_base: float          # how many x the sector base-rate window prob
    detail: Dict[str, float]
    lead_time: Optional[Dict] = None   # soonest credible time-to-breach, if any

    def summary(self) -> str:
        pct = f"{self.probability * 100:.1f}%"
        lo = f"{self.probability_band_low * 100:.1f}%"
        hi = f"{self.probability_band_high * 100:.1f}%"
        if self.lead_time:
            lt = (f"  Est. time-to-breach   : ~{self.lead_time['lead_time_days']}"
                  f" days ({_humanize_days(self.lead_time['lead_time_days'])}), "
                  f"driven by {self.lead_time['driver_name']}\n")
        else:
            lt = "  Est. time-to-breach   : no hot tactical trigger\n"
        return (
            f"CTPA v3.1 assessment ({self.calibration_mode}, "
            f"{self.sector}, {self.window_days}-day window)\n"
            f"  Structural Risk Score : {self.structural.score:5.1f} / 100\n"
            f"  Tactical Trigger Score: {self.tactical.score:5.1f} / 100\n"
            f"  P(reportable breach)  : {pct}  (band {lo}-{hi})\n"
            f"  Relative risk vs base : {self.rr_vs_base:.1f}x\n"
            f"  Risk band             : {self.risk_band}\n"
            f"{lt}"
            f"  NOTE: retrospective/illustrative; out-of-sample validation "
            f"pending. No single 'accuracy' figure is reported."
        )


def assess(structural_inputs: Dict[str, float],
           tactical_inputs: Dict[str, float],
           sector: str = "all_orgs",
           calibration_mode: str = "base_rate",
           window_days: int = DEFAULT_WINDOW_DAYS) -> Assessment:
    """Run a full CTPA v3.0 assessment.

    Inputs are dicts mapping signal keys (see STRUCTURAL_SIGNALS /
    TACTICAL_SIGNALS) to 0-100 scores where higher = worse. Missing keys
    default to the neutral midpoint (50)."""
    struct = _score_layer(STRUCTURAL_SIGNALS, structural_inputs)
    tact = _score_layer(TACTICAL_SIGNALS, tactical_inputs,
                        apply_trigger_floor=True)

    if calibration_mode == "logistic":
        cal = calibrate_logistic(struct.score, tact.score, sector, window_days)
    elif calibration_mode == "base_rate":
        cal = calibrate_base_rate(struct.score, tact.score, sector, window_days)
    else:
        raise ValueError("calibration_mode must be 'base_rate' or 'logistic'")

    p = cal["probability"]
    base_window = cal["base_window"]
    rr_vs_base = p / base_window if base_window > 0 else float("nan")

    # Uncertainty band: widen with the number of missing signals to honestly
    # reflect input incompleteness (small-sample / data-coverage humility).
    missing = len(struct.missing) + len(tact.missing)
    rel_width = 0.25 + 0.10 * missing      # +/- as fraction of p
    lo = max(0.0, p * (1 - rel_width))
    hi = min(0.98, p * (1 + rel_width))

    return Assessment(
        structural=struct,
        tactical=tact,
        probability=p,
        probability_band_low=lo,
        probability_band_high=hi,
        risk_band=band(p),
        calibration_mode=calibration_mode,
        sector=sector,
        window_days=window_days,
        rr_vs_base=rr_vs_base,
        detail=cal,
        lead_time=estimate_lead_time(tactical_inputs),
    )


# ---------------------------------------------------------------------------
# Calibration metric: Brier score (for honest validation, not "accuracy")
# ---------------------------------------------------------------------------
def brier_score(predicted: List[float], outcomes: List[int]) -> float:
    """Mean squared error of probabilistic forecasts. 0 = perfect,
    0.25 = uninformed coin-flip at p=0.5. CAVEAT: a low Brier score does
    not guarantee calibration and cannot be compared across populations
    with different base rates."""
    if len(predicted) != len(outcomes):
        raise ValueError("predicted and outcomes must be the same length")
    n = len(predicted)
    return sum((p - o) ** 2 for p, o in zip(predicted, outcomes)) / n


def confusion_matrix(predicted_probs: List[float],
                     outcomes: List[int],
                     threshold: float = CLASSIFICATION_THRESHOLD
                     ) -> Dict[str, int]:
    """Report TP/FP/TN/FN at an EXPLICIT threshold rather than 'accuracy'.
    With rare events, accuracy is dominated by true negatives and is
    misleading; report this matrix plus precision/recall instead."""
    tp = fp = tn = fn = 0
    for p, o in zip(predicted_probs, outcomes):
        pred = 1 if p >= threshold else 0
        if pred == 1 and o == 1:
            tp += 1
        elif pred == 1 and o == 0:
            fp += 1
        elif pred == 0 and o == 0:
            tn += 1
        else:
            fn += 1
    return {"TP": tp, "FP": fp, "TN": tn, "FN": fn,
            "precision": tp / (tp + fp) if (tp + fp) else float("nan"),
            "recall": tp / (tp + fn) if (tp + fn) else float("nan")}


# ===========================================================================
# STUBBED LIVE-FEED HOOKS
# ===========================================================================
# These return the structure a real integration would produce and convert
# raw feed data into 0-100 signal scores. They are intentionally inert and
# clearly flagged. Wire real API clients into the fetch_* functions later.
# ===========================================================================

class FeedNotConfigured(Exception):
    """Raised when a live feed is called without configuration."""


@dataclass
class FeedConfig:
    stealer_log_api_key: Optional[str] = None     # e.g. HudsonRock / Flare / SpyCloud
    cisa_kev_enabled: bool = False                 # CISA KEV catalog (public)
    epss_enabled: bool = False                     # FIRST.org EPSS API (public)
    shodan_api_key: Optional[str] = None           # Shodan / Censys
    darkweb_api_key: Optional[str] = None          # IAB / dark-web monitoring


def fetch_stealer_log_exposure(domain: str, cfg: FeedConfig) -> Dict:
    """STUB. Real impl: query a stealer-log / dark-web provider for corporate
    credentials tied to `domain`. Return raw counts + freshness."""
    if not cfg.stealer_log_api_key:
        raise FeedNotConfigured("set FeedConfig.stealer_log_api_key")
    # --- real API call goes here ---
    return {"domain": domain, "corp_credentials": 0, "fresh_logs_30d": 0,
            "oauth_token_exposure": 0, "_stub": True}


def fetch_cisa_kev_matches(tech_stack: List[str], cfg: FeedConfig) -> Dict:
    """STUB. Real impl: pull CISA KEV catalog (public JSON) and match the
    org's detected edge/tech stack to known-exploited, ransomware-flagged
    CVEs (e.g. Ivanti, Citrix CVE-2025-5777 'CitrixBleed 2')."""
    if not cfg.cisa_kev_enabled:
        raise FeedNotConfigured("set FeedConfig.cisa_kev_enabled = True")
    return {"tech_stack": tech_stack, "kev_matches": [],
            "ransomware_flagged": 0, "_stub": True}


def fetch_epss_scores(cves: List[str], cfg: FeedConfig) -> Dict:
    """STUB. Real impl: query FIRST.org EPSS API for exploitation
    probabilities of CVEs present in the org's stack."""
    if not cfg.epss_enabled:
        raise FeedNotConfigured("set FeedConfig.epss_enabled = True")
    return {cve: None for cve in cves} | {"_stub": True}


def fetch_attack_surface(domain: str, cfg: FeedConfig) -> Dict:
    """STUB. Real impl: Shodan/Censys scan for internet-facing edge
    appliances, open ports, EOL software, expired certs."""
    if not cfg.shodan_api_key:
        raise FeedNotConfigured("set FeedConfig.shodan_api_key")
    return {"domain": domain, "edge_appliances": [], "open_high_risk_ports": 0,
            "expired_certs": 0, "eol_software": 0, "_stub": True}


# --- Converters: raw feed payloads -> 0-100 signal scores ------------------
# Kept separate and simple so the mapping logic is auditable.

def credential_score_from_feed(payload: Dict) -> float:
    """Heuristic: fresh corporate creds in stealer logs is the strongest
    leading indicator. Any fresh exposure pushes high quickly."""
    fresh = payload.get("fresh_logs_30d", 0)
    corp = payload.get("corp_credentials", 0)
    oauth = payload.get("oauth_token_exposure", 0)
    score = min(100.0, 8 * fresh + 1.5 * corp + 20 * oauth)
    return score


def exploitation_score_from_feed(kev: Dict, epss: Dict) -> float:
    """Heuristic: a ransomware-flagged KEV match on internet-facing tech is
    near-maximal pressure; otherwise scale by EPSS-high CVE count."""
    rw = kev.get("ransomware_flagged", 0)
    if rw:
        return min(100.0, 70 + 10 * rw)
    high_epss = sum(1 for k, v in epss.items()
                    if isinstance(v, (int, float)) and v >= 0.5)
    return min(100.0, 20 * high_epss)


# ===========================================================================
# Built-in illustrative profiles (presets) for demonstration / back-testing
# ===========================================================================
# These are ILLUSTRATIVE reconstructions for demonstrating the model, built
# from publicly reported root-cause descriptions. They are NOT validated
# ground-truth scorings.

PRESETS: Dict[str, Dict] = {
    "change_healthcare_2024": {
        # ALPHV/BlackCat used stolen creds on a Citrix remote-access portal
        # lacking MFA, deployed ransomware 9 days after access. ~190M+ affected.
        "sector": "healthcare_large",
        "structural": {"attack_surface": 88, "hygiene": 80, "supply_chain": 70,
                       "vendor_software_exposure": 60, "context": 75},
        "tactical": {"credential_exposure": 90, "active_exploitation": 85,
                     "targeting_signal": 70, "geopolitical_ddos": 20,
                     "peer_vendor_cluster": 40},
        "outcome": 1,
    },
    "well_secured_health_system": {
        "sector": "healthcare_large",
        "structural": {"attack_surface": 20, "hygiene": 18, "supply_chain": 30,
                       "vendor_software_exposure": 15, "context": 60},
        "tactical": {"credential_exposure": 10, "active_exploitation": 12,
                     "targeting_signal": 25, "geopolitical_ddos": 15,
                     "peer_vendor_cluster": 10},
        "outcome": 0,
    },
    "mid_financial_borderline": {
        "sector": "financial",
        "structural": {"attack_surface": 52, "hygiene": 48, "supply_chain": 55,
                       "vendor_software_exposure": 45, "context": 60},
        "tactical": {"credential_exposure": 45, "active_exploitation": 40,
                     "targeting_signal": 50, "geopolitical_ddos": 45,
                     "peer_vendor_cluster": 40},
        "outcome": 0,
    },
    "moveit_german_bank_2023": {
        # Cl0p mass-exploited MOVEit (CVE-2023-34362) at shared vendor Majorel;
        # Deutsche/Postbank/ING/Commerzbank breached. The v3.1 archetype:
        # file-transfer vendor exposure + active exploitation + peer cluster.
        "sector": "financial",
        "structural": {"attack_surface": 55, "hygiene": 50, "supply_chain": 80,
                       "vendor_software_exposure": 95, "context": 78},
        "tactical": {"credential_exposure": 40, "active_exploitation": 92,
                     "targeting_signal": 65, "geopolitical_ddos": 30,
                     "peer_vendor_cluster": 90},
        "outcome": 1,
    },
}


def assess_preset(name: str, calibration_mode: str = "base_rate",
                  window_days: int = DEFAULT_WINDOW_DAYS) -> Assessment:
    p = PRESETS[name]
    return assess(p["structural"], p["tactical"], sector=p["sector"],
                  calibration_mode=calibration_mode, window_days=window_days)


# ===========================================================================
# CLI
# ===========================================================================
def _demo() -> None:
    print("=" * 72)
    print("CTPA v3.0 reference engine - demonstration")
    print("=" * 72)
    for name in PRESETS:
        for mode in ("base_rate", "logistic"):
            a = assess_preset(name, calibration_mode=mode)
            print(f"\n[{name}]  ({mode})")
            print(a.summary())

    # Honest validation framing on the preset set.
    print("\n" + "=" * 72)
    print("Illustrative back-test (3 presets) - confusion matrix, NOT accuracy")
    print("=" * 72)
    probs, outcomes = [], []
    for name, p in PRESETS.items():
        a = assess(p["structural"], p["tactical"], sector=p["sector"],
                   calibration_mode="base_rate")
        probs.append(a.probability)
        outcomes.append(p["outcome"])
    cm = confusion_matrix(probs, outcomes)
    print(f"  confusion matrix     : {cm}")
    print(f"  Brier score          : {brier_score(probs, outcomes):.4f}")
    print("  NOTE: n=3 here (n=12 in full set) is far too small for a stable")
    print("  accuracy/AUC estimate. Treat as retrospective concordance only;")
    print("  prospective time-split validation on a larger sample is pending.")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="CTPA v3.0 scoring engine")
    parser.add_argument("--preset", choices=list(PRESETS.keys()))
    parser.add_argument("--mode", choices=["base_rate", "logistic"],
                        default="base_rate")
    parser.add_argument("--sector", choices=list(BASE_RATES_ANNUAL.keys()),
                        default="all_orgs")
    parser.add_argument("--window", type=int, default=DEFAULT_WINDOW_DAYS)
    parser.add_argument("--demo", action="store_true")
    args = parser.parse_args()

    if args.demo or not args.preset:
        _demo()
    else:
        a = assess_preset(args.preset, calibration_mode=args.mode,
                          window_days=args.window)
        print(a.summary())


# ===========================================================================
# SOURCES (directional vendor figures are NOT independently audited)
# ===========================================================================
# - Mandiant M-Trends 2026: exploits #1 vector 32%; vishing #2 at 11%;
#   median dwell 14 days.
# - Verizon DBIR 2025: credential abuse 22%; vuln exploitation 20% (+34% YoY);
#   edge/VPN exploitation ~8x rise; 54% of ransomware victims had domain
#   creds in infostealer logs pre-attack; third-party 30%; ransomware in 44%.
# - IBM Cost of a Data Breach 2025: phishing #1 vector 16%; 16% of breaches
#   involve attacker AI; MTTI+contain 241d global / 279d healthcare.
# - Bitsight / Marsh McLennan: rating <500 ~5x breach likelihood vs 700+;
#   <600 = 6.4x ransomware vs 750+ (externally validated AIR/IHS Markit).
# - SecurityScorecard: 'F' = 13.8x breach likelihood vs 'A'.
# - Black Kite RSI 2025: RSI>0.8 = 96x vs <0.2; only 0.82% score >0.8.
# - RiskRecon/Cyentia: unsafe network services strongest single predictor;
#   full telemetry 22x firmographics; firmographics R^2 < 4.8%.
# - EPSS: logistic regression, ~16 public features, ROC-AUC 0.838.
# - Cyentia IRIS 2025: ~9.3% annual significant-event prob (verify final PDF).
# - Change Healthcare: ALPHV/BlackCat, stolen creds on Citrix portal w/o MFA;
#   ~190M (TechCrunch 2025-01-24) -> 192.7M (HHS OCR 2025-07-31); $3.1B cost.
# - CitrixBleed 2 CVE-2025-5777: KEV 2025-07-10; ~11.5M attack attempts.
# ===========================================================================
