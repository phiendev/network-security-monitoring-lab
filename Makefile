SHELL := /bin/bash
.DEFAULT_GOAL := help

.PHONY: help up down reset logs status smoke attacks benign test-rules hunt report verify evidence

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "; printf "\nUsage:\n  make \033[36m<target>\033[0m\n\nTargets:\n"} /^[a-zA-Z_-]+:.*?## / { printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

up: ## Start the NSM lab and wait until ready
	./scripts/up.sh

down: ## Stop the lab, keep runtime logs and volumes
	./scripts/down.sh

reset: ## Stop the lab and delete volumes and runtime logs/pcap
	./scripts/down.sh --volumes

logs: ## Follow container logs
	docker compose logs -f --tail=100

status: ## Show container status
	docker compose ps

smoke: ## Verify routing/connectivity across lab segments
	./scripts/smoke.sh

attacks: ## Send all network attack scenarios
	./scripts/attacks/run-all.sh

benign: ## Send benign baseline traffic (negative test)
	./scripts/attacks/benign.sh

test-rules: ## Validate Suricata local rules
	@docker run --rm --entrypoint sh \
	  -v "$(CURDIR)/detections/suricata/local.rules:/rules/local.rules:ro" \
	  jasonish/suricata@sha256:95cdabc09d8b52c0c783e421793e9434568b7bafba3b8cf9e192e00593f39cdf \
	  -c 'suricata -T -c /etc/suricata/suricata.yaml -S /rules/local.rules'

hunt: ## Run hunting analysis over Zeek logs
	python3 ./scripts/hunt/hunt.py

report: ## Summarize Suricata alerts and Zeek notices
	./scripts/report.sh

verify: test-rules ## Full end-to-end check from a clean lab
	./scripts/verify.sh

evidence: ## Run verify from a clean lab and save evidence under docs/evidence
	./scripts/evidence.sh
