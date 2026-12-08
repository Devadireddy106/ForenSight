# ForenSight Pricing & Plan Limits

Plan limits are enforced in code via `app/core/plans.py`. Payment processing is intentionally stubbed (`PaymentProviderStub`) with zero live keys for self-hosted/portfolio deployments.

| Plan Tier | Price | Monthly Cases | Max Upload | PDF Watermark | MSP White-Label | Max Retention |
|---|---|---:|---:|:---:|:---:|---:|
| `free` | Rs. 0 / month | 1 | 20 MB | Yes | No | 30 days |
| `per_case` | Rs. 999 / case | 1 credit/purchase | 200 MB | No | No | 180 days |
| `pro` | Rs. 2,499 / month | 15 | 200 MB | No | No | 365 days |
| `msp` | Rs. 9,999 / month | Unlimited | 500 MB | No | Yes | 730 days |
