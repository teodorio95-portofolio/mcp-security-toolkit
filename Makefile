# mcp-security-toolkit — a local MCP server exposing security scanners as tools.
#   make help     # list targets
SERVER := mcp-security-toolkit

.PHONY: help up inspect test down

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

up: ## Create the venv and install the server + dev deps (uv sync)
	uv sync

inspect: up ## Launch the MCP Inspector against the server (no AI, free) -> http://localhost:6274
	npx @modelcontextprotocol/inspector uv run $(SERVER)

test: up ## Run the test suite
	uv run pytest -q

down: ## Remove the venv and caches
	rm -rf .venv .pytest_cache .ruff_cache
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
