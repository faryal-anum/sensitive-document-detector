# Design notes

## Privacy model

The safest way to check a document for sensitive data is to never send it anywhere. This tool is standard library only and fully offline, so it can run on the same machine that holds the document. Reports mask every value, showing only enough characters to recognise the type.

## Design choices

- **Specific patterns first.** IBAN and CNIC are matched before shorter patterns, and claimed character spans are not matched again, so one identifier produces one finding.
- **Checksum validation.** Card candidates must pass the Luhn check. This single rule removes most false positives from order numbers and reference codes.
- **Risk score, not just a list.** Each identifier type carries a weight reflecting harm if leaked. A document with a CNIC and a phone number together is riskier than either alone, and the score says so.
- **Redaction as a first class output.** Detection without a shareable copy leaves the user to edit by hand, which is where leaks happen.

## Limitations

- Pattern based detection cannot catch names, addresses, or free text secrets.
- Identifier formats change; patterns need maintenance as formats evolve.
- Scanned images need OCR before this tool can help.

## Future work

- Urdu script digit normalisation before scanning
- Name and address detection with a small local model
- Batch scanning of document folders with a summary report
