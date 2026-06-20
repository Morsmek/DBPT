"""
CTPA v3.0 - Company search
==========================

Lets a user find a company by NAME and resolve it to the identifiers the
enrichment pipeline needs (KRS / REGON / NIP / domain).

Two backends, tried in order:
  1. Built-in local index (LIVE now, no key) -- a small curated set of
     well-known Polish entities with verified KRS numbers + domains, so
     name search works immediately for demos and common targets.
  2. GUS REGON BIR1 name search (key-gated) -- the official, free, full
     national database (600k+ entities). SOAP + requires a free API key
     registered with GUS (regon_bir@stat.gov.pl). Wired but inert until
     GUS_BIR_KEY is set; falls through gracefully when absent.

Why no plain REST option: the official KRS API is lookup-by-number only,
and the KRS/PRS search portals are client-rendered SPAs with no public REST
search. BIR1 is the only official free name-search surface. Commercial REST
providers (nip24, Transparent Data) can be slotted in as a third backend.

Country note: this resolves *identity*. The high-value risk signals
(attack surface, KEV/EPSS, credentials) are domain/IP-keyed and country
agnostic -- see ctpa_enrich.py.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, asdict
from typing import List, Optional


# ---------------------------------------------------------------------------
# Candidate record
# ---------------------------------------------------------------------------
@dataclass
class CompanyHit:
    name: str
    krs: Optional[str] = None
    regon: Optional[str] = None
    nip: Optional[str] = None
    domain: Optional[str] = None
    city: Optional[str] = None
    source: str = "index"          # "index" | "bir1"

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# 1. Built-in local index (verified KRS numbers; LIVE, no key)
# ---------------------------------------------------------------------------
# KRS numbers verified against the official api-krs.ms.gov.pl. Domains are the
# primary public corporate domains (used for attack-surface / credential
# lookups downstream). Extend freely.
LOCAL_INDEX: List[CompanyHit] = [
    CompanyHit("Orange Polska S.A.", krs="0000010681",
               domain="orange.pl", city="Warszawa"),
    CompanyHit("PKO Bank Polski S.A.", krs="0000026438",
               domain="pkobp.pl", city="Warszawa"),
    CompanyHit("Bank Pekao S.A.", krs="0000014843",
               domain="pekao.com.pl", city="Warszawa"),
    CompanyHit("PZU S.A.", krs="0000009831",
               domain="pzu.pl", city="Warszawa"),
    CompanyHit("PKN Orlen S.A.", krs="0000028860",
               domain="orlen.pl", city="Plock"),
    CompanyHit("KGHM Polska Miedz S.A.", krs="0000023302",
               domain="kghm.com", city="Lubin"),
    CompanyHit("CD Projekt S.A.", krs="0000006865",
               domain="cdprojekt.com", city="Warszawa"),
    CompanyHit("Allegro.eu / Allegro.pl sp. z o.o.", krs="0000635012",
               domain="allegro.pl", city="Poznan"),
    CompanyHit("Cyfrowy Polsat S.A.", krs="0000010078",
               domain="cyfrowypolsat.pl", city="Warszawa"),
    CompanyHit("LOT Polish Airlines (PLL LOT S.A.)", krs="0000056844",
               domain="lot.com", city="Warszawa"),
    CompanyHit("Asseco Poland S.A.", krs="0000033391",
               domain="asseco.com", city="Rzeszow"),
    # KRS 0000008723: registry name now "Erste Bank Polska S.A." following the
    # 2025 Santander->Erste ownership change; same legal entity. Display both.
    CompanyHit("Santander Bank Polska S.A. (now Erste Bank Polska S.A.)",
               krs="0000008723", domain="santander.pl", city="Warszawa"),
]


def _norm(s: str) -> str:
    """Lowercase, strip legal-form noise and punctuation for fuzzy matching."""
    s = s.lower()
    s = re.sub(r"\b(s\.?a\.?|sp\.?\s*z\.?\s*o\.?\s*o\.?|spolka|akcyjna)\b",
               " ", s)
    s = re.sub(r"[^a-z0-9 ]", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def search_local_index(query: str, limit: int = 8) -> List[CompanyHit]:
    q = _norm(query)
    if not q:
        return []
    scored = []
    for hit in LOCAL_INDEX:
        n = _norm(hit.name)
        score = 0
        if q == n:
            score = 100
        elif n.startswith(q) or q in n:
            score = 70
        else:
            # token overlap
            qt, nt = set(q.split()), set(n.split())
            overlap = len(qt & nt)
            if overlap:
                score = 30 + 10 * overlap
        if score:
            scored.append((score, hit))
    scored.sort(key=lambda x: -x[0])
    return [h for _, h in scored[:limit]]


# ---------------------------------------------------------------------------
# 2. GUS REGON BIR1 name search (key-gated SOAP) -- inert until GUS_BIR_KEY
# ---------------------------------------------------------------------------
# Official endpoint (production):
#   https://wyszukiwarkaregon.stat.gov.pl/wsBIR/UslugaBIRzewnPubl.svc
# Flow: Zaloguj(key) -> session id (sid header) -> DaneSzukajPodmioty(name).
# Implemented with stdlib only; returns [] (and logs) if no key or on error.
BIR1_URL = "https://wyszukiwarkaregon.stat.gov.pl/wsBIR/UslugaBIRzewnPubl.svc"
BIR1_NS = "http://CIS/BIR/PUBL/2014/07"


def _bir1_call(action: str, body_xml: str, sid: Optional[str] = None,
               timeout: int = 20) -> Optional[str]:
    import urllib.request
    envelope = f"""<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:ns="{BIR1_NS}">
  <soap:Header xmlns:wsa="http://www.w3.org/2005/08/addressing">
    <wsa:To>{BIR1_URL}</wsa:To>
    <wsa:Action>{action}</wsa:Action>
  </soap:Header>
  <soap:Body>{body_xml}</soap:Body>
</soap:Envelope>"""
    headers = {"Content-Type": 'application/soap+xml; charset=utf-8'}
    if sid:
        headers["sid"] = sid
    try:
        req = urllib.request.Request(BIR1_URL, data=envelope.encode("utf-8"),
                                     headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", "replace")
    except Exception as exc:                       # noqa: BLE001
        print(f"  [warn] BIR1 call failed ({action.split('/')[-1]}): {exc}")
        return None


def get_bir_key(api_key: Optional[str] = None) -> Optional[str]:
    """Resolve the GUS BIR1 key from (in order): explicit arg, GUS_BIR_KEY
    env var, or a 'gus_bir_key.txt' file next to the app / in ~/.ctpa.
    Keeping it out of code/repo. Returns None if not configured."""
    if api_key:
        return api_key.strip()
    env = os.environ.get("GUS_BIR_KEY")
    if env:
        return env.strip()
    for path in (
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "gus_bir_key.txt"),
        os.path.join(os.path.expanduser("~"), ".ctpa", "gus_bir_key.txt"),
    ):
        try:
            with open(path, "r", encoding="utf-8") as f:
                k = f.read().strip()
                if k:
                    return k
        except Exception:                          # noqa: BLE001
            pass
    return None


def _unwrap(resp: str) -> str:
    """Production BIR1 wraps the result in MTOM multipart and HTML-escapes the
    inner XML. Strip that so we can parse the real <dane>/<Result> tags."""
    import html
    return html.unescape(resp or "")


def _bir1_login(key: str) -> Optional[str]:
    body = (f'<ns:Zaloguj><ns:pKluczUzytkownika>{key}'
            f'</ns:pKluczUzytkownika></ns:Zaloguj>')
    resp = _bir1_call(f"{BIR1_NS}/IUslugaBIRzewnPubl/Zaloguj", body)
    if not resp:
        return None
    m = re.search(r"<ZalogujResult>([^<]+)</ZalogujResult>", _unwrap(resp))
    sid = m.group(1).strip() if m else None
    return sid or None


def _bir1_parse_rows(resp: str, limit: int) -> List[CompanyHit]:
    inner = _unwrap(resp)
    hits: List[CompanyHit] = []
    for row in re.findall(r"<dane>(.*?)</dane>", inner, re.S):
        def field(tag):
            mm = re.search(rf"<{tag}>([^<]*)</{tag}>", row)
            return (mm.group(1).strip() if mm and mm.group(1).strip() else None)
        nm = (field("Nazwa") or field("Nazwa1") or "(no name)")
        hits.append(CompanyHit(
            name=nm, regon=field("Regon"), nip=field("Nip"),
            city=field("Miejscowosc"), source="bir1"))
        if len(hits) >= limit:
            break
    return hits


def search_bir1(query: str, api_key: Optional[str] = None,
                limit: int = 8) -> List[CompanyHit]:
    """Search the full GUS REGON database by name (or by NIP/REGON if the query
    is all digits). Requires a configured key; returns [] otherwise."""
    key = get_bir_key(api_key)
    if not key:
        return []
    sid = _bir1_login(key)
    if not sid:
        print("  [warn] BIR1 login failed (bad/expired key or rate limit)")
        return []
    digits = re.sub(r"[^0-9]", "", query)
    dc = f'xmlns:dat="{BIR1_NS}/DataContract"'
    if digits and len(digits) in (9, 10, 14):   # REGON-9, NIP-10, REGON-14
        tag = "Nip" if len(digits) == 10 else "Regon"
        params = f'<dat:{tag} {dc}>{digits}</dat:{tag}>'
    else:
        params = f'<dat:Nazwa {dc}>{query}</dat:Nazwa>'
    body = (f'<ns:DaneSzukajPodmioty><ns:pParametryWyszukiwania>{params}'
            f'</ns:pParametryWyszukiwania></ns:DaneSzukajPodmioty>')
    resp = _bir1_call(f"{BIR1_NS}/IUslugaBIRzewnPubl/DaneSzukajPodmioty",
                      body, sid=sid)
    if not resp:
        return []
    return _bir1_parse_rows(resp, limit)


def bir1_status(api_key: Optional[str] = None) -> dict:
    """For the feeds panel / diagnostics: is BIR1 configured and logging in?"""
    key = get_bir_key(api_key)
    if not key:
        return {"configured": False, "ok": False,
                "detail": "no key (set GUS_BIR_KEY or gus_bir_key.txt)"}
    sid = _bir1_login(key)
    return {"configured": True, "ok": bool(sid),
            "detail": "logged in — full national search active" if sid
            else "key rejected or rate-limited"}


# ---------------------------------------------------------------------------
# Unified search: local index first, then BIR1 (if keyed), de-duplicated
# ---------------------------------------------------------------------------
def search_company(query: str, api_key: Optional[str] = None,
                   limit: int = 8) -> List[CompanyHit]:
    """Search by company name. Returns ranked candidates from the local index
    plus BIR1 (if a GUS key is configured)."""
    results = search_local_index(query, limit=limit)
    seen = {(_norm(h.name)) for h in results}
    if len(results) < limit:
        for h in search_bir1(query, api_key=api_key, limit=limit):
            if _norm(h.name) not in seen:
                results.append(h)
                seen.add(_norm(h.name))
            if len(results) >= limit:
                break
    return results


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="CTPA v3.0 company search")
    p.add_argument("query", nargs="?", default="orange")
    args = p.parse_args()
    hits = search_company(args.query)
    if not hits:
                print(f"No matches for '{args.query}'. "
              f"(Set GUS_BIR_KEY for full national search.)")
    for h in hits:
        ident = h.krs and f"KRS {h.krs}" or h.regon and f"REGON {h.regon}" or "?"
        print(f"  [{h.source}] {h.name:<42} {ident:<16} {h.domain or ''}")
