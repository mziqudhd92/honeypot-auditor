LINT_PATHS := src tests docs/scripts honeypot-auditor.py

.PHONY: install test test-cov lint security build clean

install:
	pip install -e ".[full,dev,security]"

test:
	pytest --no-cov -m "not integration"

test-cov:
	pytest -m "not integration"
	@echo "HTML report: htmlcov/index.html"

lint:
	ruff check $(LINT_PATHS)
	ruff format --check $(LINT_PATHS)
	mypy src/honeypot_auditor

security:
	semgrep scan --config p/python --config p/security-audit --config p/secrets --error --metrics off .
	bandit -c pyproject.toml -r src honeypot-auditor.py
	pip-audit
	detect-secrets scan --exclude-files 'tests/fixtures/.*' --exclude-files 'src/honeypot_auditor/data/tls_profiles\.json' --exclude-files 'src/honeypot_auditor/data/cdn_tls_profiles\.json' > .detect-secrets.json
	python -c 'import json; data=json.load(open(".detect-secrets.json", encoding="utf-8")); assert not any(data["results"].values()), data["results"]'
	@rm -f .detect-secrets.json
	@gitleaks git --redact --verbose || { echo "Install gitleaks to run the history scan"; exit 1; }

build:
	python -m build

clean:
	rm -rf .pytest_cache .ruff_cache htmlcov coverage.xml .coverage .coverage.* dist build *.egg-info
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
