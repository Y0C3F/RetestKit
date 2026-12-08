# Contributing to RetestKit

1. Fork the repository and create a feature branch.
2. Install dependencies in a Python 3.12+ virtual environment (`pip install -r requirements.txt && pip install -e .`).
3. Ensure all new verification handlers are strictly non-destructive, fail-closed, and covered by unit/integration tests.
4. Run `pytest tests -v` before opening a pull request.
