# Dataset Validation Report — `synthetic_suite.csv`

- **Validation Status:** `PASS`
- **Source File:** `/app/applet/topoguard/data/synthetic/synthetic_suite.csv`
- **Total Rows:** `225`
- **Distinct Time Windows:** `40`
- **Chronologically Sorted:** `True`
- **Timestamp Range (Epoch):** `[1735689600.0, 1735689717.65]`

## Provenance Breakdown

| Provenance | Row Count |
| --- | ---: |
| `synthetic` | 225 |

## Label Distribution

| Binary Label | Count |
| --- | ---: |
| `0` (Benign / Normal) | 160 |
| `1` (Attack / Anomaly) | 65 |
| **Positive Ratio** | `0.2889` |

### Original Ground-Truth Labels

| Original Label | Count |
| --- | ---: |
| `SYNTHETIC_HIGH_VOLUME` | 15 |
| `SYNTHETIC_LOW_RATE_DISTRIBUTED` | 30 |
| `SYNTHETIC_NORMAL` | 160 |
| `SYNTHETIC_SUSPICIOUS_IDENTITY` | 10 |
| `SYNTHETIC_UNUSUAL_TRAFFIC` | 10 |

## Quality & Integrity Checks

| Check | Count |
| --- | ---: |
| Missing / NaN / Inf Values (total) | 0 |
| Invalid Feature Types (total) | 0 |
| Negative Non-Negative Features | 0 |
| Exact Duplicate Rows | 0 |
| Invalid / Placeholder IPv4 Rows | 0 |
| Invalid IANA Protocol Rows | 0 |
| Label Contradictions | 0 |
| Provenance Mismatches | 0 |
