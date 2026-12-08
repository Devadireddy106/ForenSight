# Contributing to ForenSight

Thank you for contributing to ForenSight!

## Development Setup

```bash
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\Activate.ps1 on Windows
pip install -r requirements.txt
cp .env.example .env
```

## Coding & Security Standards

1. Add Python type hints and concise docstrings to all new functions and classes.
2. Keep functions small and single-purpose.
3. Never commit secrets, `.env`, `*.db`, `data/`, or sample evidence containing real PII.
4. Run all checks before opening a PR:
   ```bash
   pytest -v
   ruff check app tests scripts
   bandit -r app -c pyproject.toml
   ```
5. When adding a new parser or detector, include unit tests and update `scripts/generate_sample_logs.py` / `scripts/evaluate.py` if appropriate.
