
# CTPA v2.0 Risk Dashboard (Prototype)

This is a minimal Streamlit app that implements the documented CTPA v2.0 top-level
breach risk scoring formula with manual inputs for each of the five pillars and the
catalyst multiplier.

## Running locally

```bash
pip install -r requirements.txt
streamlit run app.py
```

Then open the URL shown in the terminal (typically http://localhost:8501).

## Notes

- All scores are entered manually. There is **no live data ingestion** in this prototype.
- The risk score is capped to the 0–100 range for interpretation into the documented
  risk bands.
- Use this as a sandbox to validate the algorithmic behavior and iterate toward deeper
  factor-level implementation and data integration.
