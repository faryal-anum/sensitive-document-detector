# Sensitive Document Detector

Privacy preserving detection and redaction of sensitive identifiers in multilingual documents. It scans text for CNIC numbers, Pakistani mobile numbers, email addresses, IBANs, and payment card numbers, reports a risk score, and produces a redacted copy that is safe to share. Everything runs locally; no document ever leaves the machine.

All examples and tests in this repository use fake sample data.

## How it works

```mermaid
flowchart LR
    D[Document text] --> S[Pattern scanning]
    S --> O[Overlap resolution]
    O --> L[Luhn check for card numbers]
    L --> F[Findings with masked values]
    F --> R[Risk score 0 to 100]
    F --> RD[Redacted shareable copy]
    R --> G{Safe to share?}
    G -->|Low risk| OK[Share]
    G -->|High risk| RD
```

## Features

- Detects CNIC, Pakistani mobile, email, IBAN (PK), passport style, and payment card numbers
- Luhn checksum validation so random 16 digit strings are not flagged as cards
- Overlap resolution: an IBAN is reported once, not also as fragments
- Masked findings: reports never print full sensitive values
- Risk scoring with low, medium, high, and critical levels
- One call redaction producing a shareable copy
- Zero external dependencies, Python 3.10 or newer

## Quick start

```bash
python examples/demo.py
python -m unittest discover tests
```

## Example

```python
from detector import scan, redact, is_safe_to_share

text = "CNIC: 35202-1234567-1, mobile: 0300-1234567"   # fake sample data
print(scan(text).summary())
print(redact(text))                 # CNIC: [REDACTED:CNIC], mobile: [REDACTED:PK_PHONE]
print(is_safe_to_share(redact(text)))   # True
```

## Project structure

```
src/detector.py       patterns, scanning, risk scoring, redaction
examples/demo.py      end to end scan and redaction demo
tests/test_detector.py unit tests
docs/design.md        design notes and privacy model
```

## Author

Faryal Anum, Software Engineer.

## License

MIT, see [LICENSE](LICENSE).
