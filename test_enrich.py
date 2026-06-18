import ctpa_enrich as ce

print("### Orange Polska, with analyst overrides for the estimated signals ###")
ea = ce.build_and_assess(
    krs_number="0000010681",
    vendor_products=["citrix", "ivanti"],
    extra_cves=["CVE-2025-5777"],
    overrides={"credential_exposure": 80, "attack_surface": 70, "hygiene": 65},
    calibration_mode="base_rate")
ce.print_enriched(ea)
assert ea.company.engine_sector == "large_enterprise", ea.company.engine_sector
assert ea.signals["credential_exposure"].source == "manual"

print("\n### PKD mapping sanity ###")
for pkd, exp in [("86", "healthcare_large"), ("64", "financial"),
                 ("61", "large_enterprise"), ("47", "all_orgs")]:
    nis2 = ce.PKD_TO_NIS2.get(pkd, {"class": "out_of_scope", "sector": "unknown"})
    sec = ce.SECTOR_TO_BASE_RATE.get(nis2["sector"]) or \
        ("large_enterprise" if nis2["class"] == "essential" else "all_orgs")
    ok = "OK" if sec == exp else "FAIL"
    print(f"  PKD {pkd}: NIS2 {nis2['class']:<12} -> '{sec}' (expect {exp}) {ok}")
    assert sec == exp

print("\n### Shodan without key ###")
s = ce.attack_surface_signal("orange.pl", api_key=None)
print(f"  {s}  -> source={s.source}")
assert s.source == "estimated"
print("\nALL ENRICHMENT CHECKS PASSED")
