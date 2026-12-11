# Contributing to `mcpbench-oss`

Thank you for contributing! We maintain strict quality, causality, and security standards:

1. **Minimal Surgical Diffs**: Keep PRs tightly scoped to one issue or feature.
2. **Test-First Verification**: Every PR must pass the full local test suite before opening:
   ```bash
   python -m pytest tests/ -v
   ```
3. **Zero Secret / PII Hygiene**: Never commit `.env` files, API keys, private keys, or real personal data.
4. **Pure UTF-8**: Ensure all files use clean UTF-8 encoding with zero binary junk.
