# Laya-Sensitive v1.8 Model Evaluation & Benchmarks

[English](BENCHMARKS.md) | [简体中文](BENCHMARKS.zh-CN.md)

`Laya-Sensitive v1.8` is a sensitive-content detection and span-level redaction engine designed for low-false-positive runtime guardrails and private deployment. It detects four sensitive categories — **credentials (`credentials`)**, **identity documents (`identity_documents`)**, **private financial (`private_financial`)**, and **private health (`private_health`)** — and automatically locates character spans to produce partial `[REDACTED]` output while preserving surrounding JSON / XML / `.env` structure.

---

## 1. Detection Accuracy (Offline Holdout Set)

| Metric | Result |
|---|---:|
| **Overall Detection F1 (Holdout Test Set)** | **96.58%** |
| **False Positive Rate (FPR, Holdout Test Set)** | **1.55%** |
| **Credentials Recall** | **99.44% – 100%** |
| **Hard Contrastive Set (Real Secrets vs. Look-alike Hashes / UUIDs / Env Vars)** | **0% FPR** |
| **Residual Production False Positives vs. Previous Version** | **-68.6%** |

---

## 2. Span Localization & Partial Masking

| Metric | Result | Notes |
|---|---:|---|
| **Effective Credential Masking Rate** | **94.77%** | Obscures core characters so leaked secrets are invalidated |
| **Full Credential Span Coverage** | **89.5% – 91.9%** | 100% character coverage of raw secret values |
| **Identity Documents Span F1** | **82.78%** | Precision `84.3%` / Recall `81.3%` |
| **Private Financial Span F1** | **78.04%** | Precision `82.2%` / Recall `74.3%` |
| **Common CLI Credential Masking Rate** | **100%** | Covers `curl`, `mysql`, `redis`, `docker`, `git`, etc. |
| **Benign Text Over-Masking Rate** | **0.78%** | Virtually zero false redaction on SHA hashes, UUIDs, and placeholders |

> When sensitive content is detected but exact spans cannot be safely localized, the engine automatically falls back to full-segment redaction (`[内容敏感，已被本地过滤]`) so raw secrets are never leaked.

---

## 3. Local CPU Inference Latency (FP32, 6 CPU Cores)

| Input Length | Average Latency |
|---|---:|
| Short (`< 256` tokens) | **`~72 ms`** |
| Medium (`256 – 511` tokens) | **`~291 ms`** |
| Long (`512 – 1024` tokens) | **`~450 – 650 ms`** |
| Repeated input (cache hit) | **`< 10 ms`** |

---

## 4. API Response Example

The endpoint is wire-compatible with OpenAI Chat Completions (`POST /v1/chat/completions`) as well as `POST /v1/sensitive/check`, returning the decision action, category scores, character `spans`, and redacted `safe_content`:

```json
{
  "action": "block",
  "categories": ["credentials"],
  "safe_content": "{\"sha256\": \"dd55df...\", \"auth\": {\"bearer_token\": \"[REDACTED]\"}}",
  "coverage_complete": true,
  "scores": {
    "credentials": 0.9942,
    "identity_documents": 0.0011,
    "private_financial": 0.0008,
    "private_health": 0.0003
  },
  "spans": [
    {"category": "credentials", "start": 127, "end": 165}
  ],
  "span_status": "complete"
}
```
