# Secret Scanner CLI

This is a simple Python CLI tool that scans files and directories for common hardcoded secret patterns such as API keys, passwords, tokens, and private keys.

Files
- `scan_secrets.py` - Main CLI scanner
- `sample_files/` - Example files containing fake secrets to demonstrate detection

Detection logic
- Uses regular expressions to match common patterns. The scanner includes at least these 5 patterns (sourced from common token regex lists):
  - AWS Access Key ID: `AKIA[0-9A-Z]{16}`
  - Google API Key: `AIza[0-9A-Za-z\-_]{35}`
  - JWTs: `eyJ[0-9A-Za-z_-]+\.[0-9A-Za-z_-]+\.[0-9A-Za-z_-]+`
  - Private key header: `-----BEGIN (?:RSA )?PRIVATE KEY-----`
  - Password assignments: `(?i)password\s*[:=]\s*['\"]?(.{1,200})['\"]?`

Other patterns included: Slack tokens, generic api_key assignments, AWS secret access key heuristics.

Usage
1. Ensure you have Python 3.6+
2. Run the scanner:

```powershell
python scan_secrets.py -p sample_files
```

Options
- `-p/--path` File or directory to scan (required)
- `-o/--output` Save report to a file
- `-f/--format` Output format: text (default), json, csv
- `-r/--no-recursive` Do not recurse into subdirectories
- `-v/--verbose` Verbose logging

Notes and limitations
- This tool is for demonstration and educational purposes. Regex-based detection can generate false positives and false negatives.
- Do not use this as a replacement for specialized secret-detection tools in production.

Recording requirement
- The final deliverable must include a 1-minute screen recording showing the scanner being run against `sample_files/` and the results printed. Use any screen capture tool (e.g., OBS, QuickTime, or built-in OS recorder) to make the recording.
