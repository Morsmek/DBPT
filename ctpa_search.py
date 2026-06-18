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


def search_bir1(query: str, api_key: Optional[str] = None,
                limit: int = 8) -> List[CompanyHit]:
    key = api_key or os.environ.get("GUS_BIR_KEY")
    if not key:
        return []                       # inert without a key
    # 1) login -> session id
    login_body = f"<ns:Zaloguj><ns:pKluczUzytkownika>{key}</ns:pKluczUzytkownika></ns:Zaloguj>"
    resp = _bir1_call(f"{BIR1_NS}/IUslugaBIRzewnPubl/Zaloguj", login_body)
    if not resp:
        return []
    m = re.search(r"<ZalogujResult>([^<]+)</ZalogujResult>", resp)
    sid = m.group(1) if m else None
    if not sid:
        print("  [warn] BIR1 login returned no session id (bad key?)")
        return []
    # 2) search by name
    search_body = (
        "<ns:DaneSzukajPodmioty><ns:pParametryWyszukiwania>"
        f"<dat:Nazwa xmlns:dat=\"{BIR1_NS}/DataContract\">{query}</dat:Nazwa>"
        "</ns:pParametryWyszukiwania></ns:DaneSzukajPodmioty>")
    resp = _bir1_call(f"{BIR1_NS}/IUslugaBIRzewnPubl/DaneSzukajPodmioty",
                      search_body, sid=sid)
    if not resp:
        return []
    # BIR1 returns an XML-as-string payload inside the result; parse rows.
    hits: List[CompanyHit] = []
    for row in re.findall(r"<dane>(.*?)</dane>", resp, re.S):
        def field(tag):
            mm = re.search(rf"<{tag}>([^<]*)</{tag}>", row)
            return mm.group(1) if mm else None
        hits.append(CompanyHit(
            name=field("Nazwa") or "(no name)",
            regon=field("Regon"), nip=field("Nip"),
            city=field("Miejscowosc"), source="bir1"))
        if len(hits) >= limit:
            break
    return hits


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
