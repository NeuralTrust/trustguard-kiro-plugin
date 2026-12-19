.PHONY: test lint install-local uninstall-local uninstall-all setup-key

# Kiro workspace that receives .kiro/hooks/trustguard-*.json
WORKSPACE ?= $(CURDIR)

test: ## Run the offline test suite (mock TrustGuard, no real key)
	bash tests/run-tests.sh

lint: ## Syntax-check the sources
	for f in trustguard/trustguard-hook.sh scripts/*.sh tests/run-tests.sh; do bash -n "$$f" || exit 1; done
	python3 -m py_compile trustguard/trustguard_hook.py scripts/install-hooks.py tests/mock_trustguard.py tests/mock_broker.py

# Copies the runtime to ~/.trustguard/kiro/ and writes the workspace hooks with
# absolute paths (Kiro runs hook commands with the workspace as cwd).
install-local: ## Install runtime + wire WORKSPACE=/path/to/project
	@bash scripts/install.sh "$(WORKSPACE)"

uninstall-local: ## Remove the TrustGuard hooks from WORKSPACE
	@bash scripts/uninstall.sh "$(WORKSPACE)"

uninstall-all: ## Also remove ~/.trustguard/kiro/ and logs (keeps kiro.json)
	@bash scripts/uninstall.sh "$(WORKSPACE)" --all

setup-key: ## Write ~/.trustguard/kiro.json (hidden key prompt) and self-test
	@bash scripts/setup-key.sh
