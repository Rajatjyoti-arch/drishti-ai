# Drishti AI

Drishti AI is a Python and Rust security research prototype for B2B travel APIs. It models relationships between agencies, bookings, quotes and payment states, and gives security reviewers structured evidence they can use to assess a finding.

## What it demonstrates

| Engineering area | Implementation |
| --- | --- |
| **API inventory** | Normalize observed routes into endpoint templates and redact sensitive request parameters during discovery. |
| **Travel domain model** | Represent roles, tenants and journey states so reviews can express business rules such as tenant isolation and server-owned pricing. |
| **Policy boundary** | Keep scope, credential handling, request budgets and evidence recording under deterministic controls. |
| **Evidence handling** | Redact sensitive fields, limit stored payload sizes and verify a hash-chained audit ledger. |
| **Finding lifecycle** | Track findings through verification, remediation and retesting. |

The prototype uses synthetic travel data for evaluation. The Python modules cover route analysis, the journey graph and findings. The Rust code contains the policy service and supporting fixtures.

## Run the offline checks

Use Python 3.11 or later. This selection passed 25 tests in a fresh checkout. The tests use local fixtures to check route normalization, evidence redaction, ledger integrity and finding lifecycle transitions.

```bash
git clone https://github.com/Rajatjyoti-arch/drishti-ai.git
cd drishti-ai
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest -q \
  tests/test_endpoint_normalizer.py \
  tests/test_evidence_redaction.py \
  tests/test_audit_integrity.py \
  tests/test_finding_lifecycle.py
```

## Repository map

| Path | Responsibility |
| --- | --- |
| [Discovery](drishti/discovery) | Route normalization and discovery evidence |
| [Travel graph](drishti/graph) | Travel domain types and state transitions |
| [Audit](drishti/audit) | Evidence retention, redaction and ledger verification |
| [Verification](drishti/verifier) | Finding and evidence models |
| [Rust components](rust) | Policy and synthetic API components |

[Apache-2.0 license](LICENSE)
