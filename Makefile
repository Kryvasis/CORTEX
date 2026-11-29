# ================================================================
# Cortex Makefile -- Build, lifecycle, and diagnostics
# ================================================================

# -- Configuration -----------------------------------------------
SRC_DIR       := src
OUT_DIR       := out
.DEFAULT_GOAL := help

# -- Phony targets ------------------------------------------------
.PHONY: start start-https compile clean rebuild install uninstall doctor test-gemini help test-java test-cpp test build-ui build_UI

# Hardware-friendly default: bind all interfaces so an ESP32/SBC on the LAN can
# reach /api/rfid/scan, and force plain HTTP for the lab firmware (USE_TLS 0).
# Non-RFID /api/* routes remain loopback-only in bridge/request_boundary.py.
# Export TRINETRA_BRIDGE_HOST=127.0.0.1 if you explicitly want loopback only.
start:
	env -u TRINETRA_TLS_CERT -u TRINETRA_TLS_KEY \
		TRINETRA_BRIDGE_HOST=$${TRINETRA_BRIDGE_HOST:-0.0.0.0} \
		TRINETRA_BRIDGE_PORT=$${TRINETRA_BRIDGE_PORT:-5000} \
		python3 start_backend.py

# HTTPS variant: keeps TRINETRA_TLS_CERT/TRINETRA_TLS_KEY and still binds the
# LAN by default so a device with USE_TLS 1 can connect to the laptop IP.
start-https:
	TRINETRA_BRIDGE_HOST=$${TRINETRA_BRIDGE_HOST:-0.0.0.0} \
	TRINETRA_BRIDGE_PORT=$${TRINETRA_BRIDGE_PORT:-5000} \
	python3 start_backend.py

# ================================================================
# build-ui -- lint then build the React workspace (fails fast on lint)
# ================================================================
build-ui:
	cd frontend && { test -d node_modules || npm ci; } && npm run lint && npm run build
	@echo "Build successful: frontend/dist/"

# Alias for convenience (same recipe as build-ui)
build_UI: build-ui

# -- Java unit tests ----------------------------------------------
# Test classes with a main() entry point.  TrinetraChainStressWorker is
# compiled but not listed here: it is a helper spawned by the concurrency
# test, not a runnable suite.
JAVA_TEST_CLASSES := TrinetraNormalizedResultsTest TrinetraAuditTest \
                     TrinetraTestSelectionTest TrinetraVendorConnectorTest VendorTrainingGovernanceTest \
                     TrinetraComplianceTest TrinetraStatNormalizedResultsTest \
                     TrinetraComplianceScorerTest TrinetraNarrativeGeneratorTest \
                     TrinetraAuditReportBuilderTest TrinetraJuniperConnectorTest \
                     TrinetraMultiVendorE2ETest TrainingNormalizationTest MultiVendorSemanticFixtureTest \
                     ConfigObservationsVendorTest TrinetraSbcDeviceProvenanceTest TrinetraExposureRegressionTest TrinetraLlmSafetyTest
RUNTIME_CP        := $(CURDIR)/$(OUT_DIR):$(CURDIR)/lib/*

# ================================================================
# help -- show available targets
# ================================================================
help:
	@echo "Cortex -- Available targets:"
	@echo "  make start        Build and start the Cortex workspace (Linux/WSL)"
	@echo ""
	@echo "  make compile      Build Java classes to $(OUT_DIR)/"
	@echo "  make build-ui     Lint then build the React workspace to frontend/dist/"
	@echo "  make clean        Remove $(OUT_DIR)/ directory"
	@echo "  make rebuild      Clean + compile"
	@echo "  make install      Install 'trinetra' as global command"
	@echo "  make uninstall    Remove global 'trinetra' command"
	@echo "  make doctor       Run system diagnostics"
	@echo "  make test-gemini  Test Gemini API connectivity"
	@echo ""

# ================================================================
# compile -- build Trinetra from source
# ================================================================
compile:
	@mkdir -p $(OUT_DIR)
	javac -Xlint:-unchecked -d $(OUT_DIR) $(SRC_DIR)/*.java
	@echo "Build successful: $(OUT_DIR)/"

# ================================================================
# install -- install trinetra as global command (~/.local/bin)
# ================================================================
install: compile
	@chmod +x $(CURDIR)/trinetra
	@mkdir -p $(HOME)/.local/bin
	@ln -sfn $(CURDIR)/trinetra $(HOME)/.local/bin/trinetra
	@echo "Installed: ~/.local/bin/trinetra"
	@echo "You can now run: trinetra -help"

# ================================================================
# uninstall -- remove global trinetra command
# ================================================================
uninstall:
	@rm -f $(HOME)/.local/bin/trinetra
	@echo "Removed: ~/.local/bin/trinetra"

# ================================================================
# clean -- remove compiled classes
# ================================================================
clean:
	rm -rf $(OUT_DIR)
	@echo "Cleaned $(OUT_DIR)/"

# ================================================================
# rebuild -- clean + compile
# ================================================================
rebuild: clean compile

# ================================================================
# test-java -- compile tests/*.java against out/ and run each suite
# Each suite runs against a throwaway -Dtrinetra.root temp dir so
# real sessions/ are never touched.  Fails if any suite exits != 0.
# ================================================================
test-java: compile
	javac -cp $(OUT_DIR) -d $(OUT_DIR) tests/*.java
	@rc=0; \
	for cls in $(JAVA_TEST_CLASSES); do \
		root=$$(mktemp -d /tmp/trinetra_test_XXXXXX); \
		echo "[$$cls]"; \
		java -Dtrinetra.root="$$root" -cp "$(RUNTIME_CP)" $$cls || rc=1; \
		rm -rf "$$root"; \
	done; \
	if [ $$rc -eq 0 ]; then echo "[+] test-java: all suites passed"; \
	else echo "[-] test-java: FAILURE(S)"; fi; \
	exit $$rc

# ================================================================
# test-cpp -- run Iskabon's C++ unit suites (own Makefile)
# ================================================================
test-cpp:
	@$(MAKE) --no-print-directory -C Iskabon test

# ================================================================
# test -- combined: Java + C++ suites
# ================================================================
test: test-java test-cpp

# ================================================================
# doctor -- run system diagnostics via Trinetra
# ================================================================
doctor: compile
	@java -Dtrinetra.root=$(CURDIR) -cp $(OUT_DIR) Trinetra -doctor

# ================================================================
# test-gemini -- verify the Gemini API through Cortex's client
# ================================================================
test-gemini: compile
	@echo "Testing the Gemini API through Cortex..."
	@java -Dtrinetra.root=$(CURDIR) -cp $(OUT_DIR) TrinetraBridgeHelper nlp-suggest "ip ssh version 1" Cisco
