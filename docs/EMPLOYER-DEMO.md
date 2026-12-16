# Employer demo: authentication alert triage

Run the existing workbench on synthetic data and then build a deterministic review queue:

```bash
python workbench.py sample_auth.csv --format json --output findings.json
python triage_prioritizer.py findings.json --output review-queue.json
python -m unittest discover -s tests -v
```

**Problem:** Raw security alerts are not an investigation queue.

**Method:** Group by the same finding entity, assign transparent heuristic severity weights, add a small bonus for distinct rule categories, and sort consistently.

**Security limitation:** Priorities are *review order*, not attack probabilities. Exact-entity grouping will not correlate an account-plus-IP finding with an IP-only finding; a real detection pipeline needs normalized entity keys, deduplication strategy, baselining, and analyst feedback.

**Interview walkthrough:** Explain sliding windows, UTC timestamps, false positives, alert fatigue, and why the scoring weights are configurable policy candidates rather than validated risk models.

**Owner evidence:** Personally run CLI and tests, capture sanitized report output, identify a false-positive example, and document a change implemented or reviewed. Keep AI-assisted contributions accurately attributed.
