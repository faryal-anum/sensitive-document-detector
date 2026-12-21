import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from detector import is_safe_to_share, redact, scan

# Fake sample data only. None of these identifiers belong to a real person.
document = (
    "Admission form (sample). Name: Example Student. "
    "CNIC: 35202-1234567-1, mobile: 0300-1234567, "
    "email: example.student@example.com. "
    "Fee account IBAN: PK36SCBL0000001123456702. "
    "Card on file: 4242 4242 4242 4242."
)
report = scan(document)
print(report.summary())
for finding in report.findings:
    print(f"  {finding.kind:<12} {finding.masked}")
print("\nRedacted copy, safe to share:")
print(redact(document))
print("\nOriginal safe to share?", is_safe_to_share(document))
print("Redacted safe to share?", is_safe_to_share(redact(document)))
