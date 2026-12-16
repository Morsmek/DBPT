CTPA v3.1 - Cyber Threat & Predictive Assessment
===============================================

WHAT IT IS
  CTPA = Cyber Threat & Predictive Assessment: predictive cyber risk scoring.
  A two-layer breach-risk model (Structural posture + Tactical triggers) with
  a calibrated breach-probability output AND an estimated time-to-breach.
  Search a company by name, pick it, and the model auto-fills from live data:
    - Polish KRS registry  -> company, sector (PKD), NIS2 + DORA class, base rate
    - CISA KEV + FIRST.org EPSS -> active-exploitation + file-transfer/ERP exposure
    - HudsonRock (free) -> infostealer credential exposure
  Signals it can't pull live (Shodan attack surface, hacktivist-DDoS Telegram
  feed, peer-disclosure cluster) are shown "estimated/needs key" and overridable.

COMPANY COVERAGE & OVERVIEW
  - Search any company: the built-in index covers major Polish orgs; set a free
    GUS BIR1 key (GUS_BIR_KEY env var; register at regon_bir@stat.gov.pl) to
    search every registered Polish company.
  - Sector / watchlist OVERVIEW (second tab in the app): pick a sector (banks,
    insurance, energy, telecom) or your watchlist and see all companies scored
    and RANKED by breach probability + soonest lead time. Click a row to open
    it in the single-company view. "↻ Refresh live" pulls live CISA KEV +
    HudsonRock data per company; default is fast cached/context scoring.
  - Watchlist persists to ~/.ctpa/watchlist.json (survives exe updates).

WHAT'S NEW IN v3.1 (from EU-financial pre-breach pattern analysis 2021-2026)
  - File-Transfer/ERP vendor exposure (Cl0p target set: MOVEit, GoAnywhere,
    Cleo, Oracle EBS, Snowflake-no-MFA) as a distinct structural signal.
  - Geopolitical/hacktivist DDoS trigger (NoName057/Killnet, 24-72h lead).
  - Peer/shared-vendor breach-cluster trigger (days-weeks follow-on).
  - DORA regulatory weight for financial entities (on top of NIS2).
  - Per-signal LEAD TIME -> output shows "how soon", not just "how likely".
  - Dominant-trigger floor: one very hot fast trigger (active exploitation,
    fresh credentials, peer cluster) drives the score instead of being
    averaged away -- reflecting that these individually precede breaches.


=====================================================================
HOW TO RUN IT  -  pick ONE of the two options
=====================================================================

OPTION A - Build a standalone app you double-click (no Python needed to RUN)
  You build it once (Python required for the build step only):
    1. Double-click  build_exe.bat
       (installs PyInstaller, then packages everything)
    2. When it finishes, your app is:   dist\CTPA.exe
    3. Double-click  dist\CTPA.exe  any time. A small console window opens,
       prints the address, and your browser opens to the tool automatically.
       Close the console window to stop it.
  After step 1-2 you can copy dist\CTPA.exe anywhere and run it without Python.

OPTION B - Just run the launcher (needs Python installed)
    python  ctpa_app.py
  Same result: starts the server and opens your browser. Ctrl-C to stop.


=====================================================================
FILES
=====================================================================
  ctpa_app.py     <- the launcher (start here / built into the exe)
  ctpa_server.py  <- local bridge server (search + assess endpoints)
  ctpa_search.py  <- company name search (built-in index + GUS BIR1 hook)
  ctpa_enrich.py  <- enrichment: KRS resolver, CISA KEV/EPSS, Shodan hook
  ctpa_engine.py  <- the scoring model (two layers, both calibration modes)
  ctpa_v3.html    <- the user interface (bundled into the exe)
  ctpa.spec       <- PyInstaller build recipe
  build_exe.bat   <- one-time build of CTPA.exe


=====================================================================
OPTIONAL UPGRADES (work without them, better with them)
=====================================================================
  Full company search (all 600k+ Polish firms, not just the built-in list):
    Register a free GUS BIR1 key (email regon_bir@stat.gov.pl), then set an
    environment variable before launching:   set GUS_BIR_KEY=your-key
  Live external attack surface:
    Get a Shodan API key, then:               set SHODAN_API_KEY=your-key
  Credential/infostealer exposure (highest-value signal, currently estimated):
    Wire a provider (HudsonRock/SpyCloud/Flare) into ctpa_enrich.py.


NOTES
  - Internet connection required for live KRS + KEV/EPSS lookups.
  - The server is local only (127.0.0.1), no login, for your own use.
  - The "probability" is a calibrated estimate with a stated window and
    relative-risk context - not a single "accuracy" number. Validation is
    retrospective/illustrative; prospective validation is pending.
