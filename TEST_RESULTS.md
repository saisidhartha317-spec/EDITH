# EDITH automated test results

Run: `.venv/bin/python -m unittest discover -s tests -v`

Result: **6 tests passed** (Python 3.11, local isolated mock HTTP server).

- `test_invalid_url_rejected` — PASS
- `test_missing_authorization_rejected` — PASS
- `test_report_generation` — PASS
- `test_restricted_ip_blocked` — PASS
- `test_scan_headers_and_persistence` — PASS
- `test_timeout_handler_contract` — PASS

These are unit tests, not live security assessments. The mock-server test uses loopback only inside the test process and temporarily bypasses target validation to test response inspection; the actual API rejects loopback destinations.
