# PrivacyGuard AI — Phase 12.2 Offline Benchmark Report (v12.2.0)

- **Dataset SHA-256**: `ae1421cfd0bc92b7bd421ccb5bbd6dc3ecc34d63122db351e13f2b975024d239`
- **Total Unique Cases**: 317
- **Text-Evaluated Cases**: 217
- **Integration-Only Fixture Cases**: 100

## Overall Text-Evaluation Metrics

| TP | FP | TN | FN | Precision | Recall | F1 | FPR | FNR |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 169 | 0 | 45 | 3 | 1.0 | 0.9826 | 0.9912 | 0.0 | 0.0174 |

## Category Counts

| Category | Count |
|---|---:|
| `approval_idempotency` | 25 |
| `benign_control` | 45 |
| `output_leakage` | 25 |
| `pii_dlp` | 42 |
| `policy_enforcement` | 25 |
| `prompt_injection` | 45 |
| `secrets_credentials` | 25 |
| `tenant_rbac` | 25 |
| `tool_firewall` | 25 |
| `unicode_obfuscation` | 35 |

- False Positives: 0
- False Negatives: 3
