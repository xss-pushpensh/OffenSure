import pytest
from offensure.triage.triage import classify_asan_output

@pytest.mark.parametrize("message,cwe", [
    ("ERROR: AddressSanitizer: stack-buffer-overflow", "CWE-121"),
    ("ERROR: AddressSanitizer: heap-use-after-free", "CWE-416"),
    ("runtime error: load of null pointer of type 'int'", "CWE-476"),
    ("runtime error: store to null pointer of type 'int'", "CWE-476"),
    ("runtime error: signed integer overflow", "CWE-190"),
    ("AddressSanitizer: attempting double-free", "CWE-415"),
])
def test_sanitizer_patterns(message, cwe):
    assert classify_asan_output(message)["cwe"] == cwe
