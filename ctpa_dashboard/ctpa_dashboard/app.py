
import streamlit as st

st.set_page_config(page_title="CTPA v2.0 Risk Dashboard", layout="wide")

st.title("CTPA v2.0 Risk Dashboard")
st.write("""Interactively test the Cyber Threat & Predictive Assessment model (CTPA v2.0) by
adjusting pillar scores and catalyst events for a given company and industry.
All scores are user-supplied; this app does not fetch live OSINT data.
""")

# Sidebar: company and industry selection
st.sidebar.header("Context")
industry = st.sidebar.selectbox(
    "Industry / sector",
    [
        "Healthcare",
        "Financial Services",
        "Technology",
        "Retail",
        "Manufacturing",
        "Energy & Utilities",
        "Government / Public Sector",
        "Other",
    ],
)

company_name = st.sidebar.text_input("Company name", value="Example Corp")

st.sidebar.markdown("---")
st.sidebar.caption(
    "This prototype focuses on the top-level CTPA formula: five pillar scores (0–100) "
    "and a catalyst multiplier (0.5–3.5)."
)

st.subheader(f"Input scores for {company_name} ({industry})")

col1, col2 = st.columns(2)
with col1:
    attacker_herd = st.slider(
        "Attacker Herd Score (0–100)",
        min_value=0,
        max_value=100,
        value=50,
help='How "hot" is this sector/target among attackers right now?',

    )
    discoverability = st.slider(
        "Target Discoverability Score (0–100)",
        min_value=0,
        max_value=100,
        value=50,
        help="How easy is it for attackers to find, profile, and reach this organization?",
    )
    victim_vulnerability = st.slider(
        "Victim Vulnerability Score (0–100)",
        min_value=0,
        max_value=100,
        value=50,
        help="How exploitable is the organization given people, process, and security posture?",
    )

with col2:
    supply_chain = st.slider(
        "Supply Chain Exposure Score (0–100)",
        min_value=0,
        max_value=100,
        value=50,
        help="How exposed is the organization through its vendor ecosystem?",
    )
    dark_web = st.slider(
        "Dark Web Threat Signal Score (0–100)",
        min_value=0,
        max_value=100,
        value=50,
        help="How strong are current dark web indicators (credentials, IAB listings, chatter)?",
    )
    catalyst_multiplier = st.slider(
        "Catalyst Multiplier (0.5–3.5)",
        min_value=0.5,
        max_value=3.5,
        value=1.0,
        step=0.1,
        help="Time-sensitive amplifiers like recent sector breaches, zero-days, vendor incidents, etc.",
    )

# Core CTPA v2.0 formula (top-level)
# BREACH_RISK_SCORE = ((A*0.20 + D*0.15 + V*0.25 + S*0.20 + W*0.20) * CATALYST)
base_score = (
    attacker_herd * 0.20
    + discoverability * 0.15
    + victim_vulnerability * 0.25
    + supply_chain * 0.20
    + dark_web * 0.20
)

breach_risk_raw = base_score * catalyst_multiplier
breach_risk_capped = max(0.0, min(100.0, breach_risk_raw))

# Map score to qualitative risk band based on documentation ranges
if breach_risk_capped < 10:
    risk_level = "Low"
    interpretation = "Background noise level"
elif breach_risk_capped < 25:
    risk_level = "Elevated"
    interpretation = "Monitor closely"
elif breach_risk_capped < 50:
    risk_level = "High"
    interpretation = "Active threat likely within 90 days"
elif breach_risk_capped < 75:
    risk_level = "Critical"
    interpretation = "Breach probable within 90 days"
else:
    risk_level = "Imminent"
    interpretation = "Breach expected within 30 days"

st.markdown("---")
st.subheader("CTPA v2.0 Output")

m1, m2, m3 = st.columns(3)
with m1:
    st.metric("Base composite score", f"{base_score:.1f}")
with m2:
    st.metric("Catalyst multiplier", f"{catalyst_multiplier:.1f}x")
with m3:
    st.metric("Breach risk score", f"{breach_risk_capped:.1f}")

st.write(f"**Risk level:** {risk_level} — {interpretation}.")

with st.expander("Show pillar breakdown"):
    st.write("Weighted contribution of each pillar to the base composite score (before catalyst).")
    weight_attacker = 0.20
    weight_discoverability = 0.15
    weight_victim = 0.25
    weight_supply = 0.20
    weight_dark = 0.20

    contributions = {
        "Attacker Herd": attacker_herd * weight_attacker,
        "Discoverability": discoverability * weight_discoverability,
        "Victim Vulnerability": victim_vulnerability * weight_victim,
        "Supply Chain": supply_chain * weight_supply,
        "Dark Web": dark_web * weight_dark,
    }

    st.bar_chart(contributions)

st.markdown("---")
st.caption(
    "This dashboard implements the documented CTPA v2.0 top-level scoring formula "
    "with manual inputs for each pillar and the catalyst multiplier. Use it as a sandbox "
    "to explore how different factor combinations change predicted breach risk."
)
