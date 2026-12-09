# Makefile for ITRS Group infrastructure-agent
# Copyright (C) 2003-2026 ITRS Group Ltd. All rights reserved

USER = root
GROUP = infra-agent

VENV ?= venv
BASE_DIR ?= infrastructure-agent
AGENT_DIR ?= /opt/itrs/infrastructure-agent
BUILD_EXE_DIR ?= $(BASE_DIR)/bin
INSTALLER_DIR ?= $(BASE_DIR)/installer
PLUGIN_INSTALL_DIR ?= $(BASE_DIR)/plugins
CFG_DIR ?= $(BASE_DIR)/cfg
CFG_CUSTOM_DIR ?= $(BASE_DIR)/cfg/custom
CFG ?= $(CFG_DIR)/agent.default.yml
VAR_DIR ?= $(BASE_DIR)/var
TAR_FILE ?= infrastructure-agent.tar.gz
AGENT_SERVICE_FILE ?= infrastructure-agent.service
CX_FREEZE_DIR ?= build/exe.linux-x86_64-3.14

# Default: host Python and host libssl. Set SHIP_WITH_PKCS11=true to freeze
# with a Python that provides ossl-modules/pkcs11.so (OpenSSL 3.0.7+) and
# bundle pkcs11-provider. Set PKCS11_PYTHON to that interpreter; otherwise
# PYTHON is used.
SHIP_WITH_PKCS11 ?= false
_SHIP_PKCS11 := $(filter true 1 yes,$(shell echo $(SHIP_WITH_PKCS11) | tr '[:upper:]' '[:lower:]'))
ifneq ($(_SHIP_PKCS11),)
ifneq ($(PKCS11_PYTHON),)
override PYTHON := $(PKCS11_PYTHON)
FREEZE_PYTHON := $(PYTHON)
else
PYTHON ?= $(shell which python3)
FREEZE_PYTHON := $(PYTHON)
endif
else
PYTHON ?= $(shell which python3)
endif
ifdef PYTHON
PYTHON_MAJOR_VERSION = $(shell $(PYTHON) -c 'import sys; print(sys.version_info.major)')
PYTHON_MINOR_VERSION = $(shell $(PYTHON) -c 'import sys; print(sys.version_info.minor)')
PYTHON_PRETTY_VERSION = $(PYTHON_MAJOR_VERSION).$(PYTHON_MINOR_VERSION)
PLATFORM = $(shell $(PYTHON) -c 'import platform; print(platform.system().lower())')
PLUGIN_DIR = infrastructure-agent-$(PLATFORM)-plugins
endif

TEST_CERTS = tests/resources/certs

# Versions of Python we support (Python 3.x)
SUPPORTED_PYTHON_MAJOR_VERSION = 3
SUPPORTED_PYTHON_MINOR_VERSIONS_MIN := 14
SUPPORTED_PYTHON_MINOR_VERSIONS_MAX := 14

check_python_version:
ifndef PYTHON
	$(error Python 3 executable cannot be found, please set the PYTHON environment variable)
else

ifneq ($(PYTHON_MAJOR_VERSION), $(SUPPORTED_PYTHON_MAJOR_VERSION))
	$(error 'PYTHON' environment variable must point to a Python $(SUPPORTED_PYTHON_MAJOR_VERSION).x executable, not Python $(PYTHON_PRETTY_VERSION))
endif

ifeq ($(shell test $(PYTHON_MINOR_VERSION) -lt $(SUPPORTED_PYTHON_MINOR_VERSIONS_MIN); echo $$?), 0)
	$(error "'PYTHON' environment variable points to a $(PYTHON_PRETTY_VERSION) executable. This is below the minimum supported version of $(SUPPORTED_PYTHON_MAJOR_VERSION).$(SUPPORTED_PYTHON_MINOR_VERSIONS_MIN)")
endif

ifeq ($(shell test $(PYTHON_MINOR_VERSION) -gt $(SUPPORTED_PYTHON_MINOR_VERSIONS_MAX); echo $$?), 0)
	$(warning "'PYTHON' environment variable points to a $(PYTHON_PRETTY_VERSION) executable. This is above the recommended maximum of $(SUPPORTED_PYTHON_MAJOR_VERSION).$(SUPPORTED_PYTHON_MINOR_VERSIONS_MAX)")
endif
endif

# pkcs11-provider 1.1 needs OpenSSL 3.0.7+. Only SHIP_WITH_PKCS11 freeze
# requires this; unit tests may still run against distro OpenSSL 3.0.2.
# OPENSSL_VERSION_INFO is (major, minor, fix, patch, status); 3.5.8 is
# (3, 5, 0, 8, 0), so compare the first four fields, not [:3].
check_freeze_openssl:
ifneq ($(_SHIP_PKCS11),)
ifeq ($(PLATFORM),linux)
ifeq ($(wildcard $(PYTHON)),)
	$(error SHIP_WITH_PKCS11 requires freeze Python at $(PYTHON))
endif
ifeq ($(shell $(PYTHON) -c 'import ssl,sys; sys.exit(0 if ssl.OPENSSL_VERSION_INFO[:4] >= (3, 0, 0, 7) else 1)'; echo $$?), 1)
	$(error Linux freeze Python must be linked to OpenSSL 3.0.7 or later for pkcs11-provider 1.1 (found $(shell $(PYTHON) -c 'import ssl; print(ssl.OPENSSL_VERSION)')))
endif
endif
endif

all:

lint:
	@# Check source code syntax
	flake8

$(TEST_CERTS):
	@# Create a certificate for the tests
	mkdir $@
	openssl req \
		-x509 \
		-newkey rsa:4096 \
		-keyout $@/key.pem \
		-out $@/cert.pem \
		-sha256 \
		-days 1 \
		-subj '/CN=test.system' \
		-nodes

test: check_python_version $(TEST_CERTS)
	@# Run unit tests using tox
	export PYTHONPATH=$(PYTHONPATH) && \
	export VIRTUALENV_EXTRA_SEARCH_DIR=$(VIRTUALENV_EXTRA_SEARCH_DIR) && \
	export VIRTUALENV_SEEDER=$(VIRTUALENV_SEEDER) && \
	tox

$(VENV): check_python_version
	@# Create virtual environment for the build
	$(PYTHON) -m venv $@
	. $(VENV)/bin/activate && pip install -r requirements.txt -c constraints.txt

$(AGENT_SERVICE_FILE):
	AGENT_BIN_PATH=$(AGENT_DIR)/bin/infrastructure-agent envsubst < $@.in > $@

ifneq ("$(wildcard $(PLUGIN_DIR))", "")
$(CFG): BUILD_CONFIG_ARGS=--install-dir $(AGENT_DIR) --plugin-config-dir $(PLUGIN_DIR)/src/config
else
$(CFG): BUILD_CONFIG_ARGS=--install-dir $(AGENT_DIR)
endif
$(CFG): $(VENV)
	@# Generate the default configuration
	$(VENV)/bin/python build_config.py $(BUILD_CONFIG_ARGS)
	mkdir -p $(CFG_DIR)
	mkdir -p $(CFG_CUSTOM_DIR)
	mv cfg/`basename $(CFG)` $(CFG_DIR)

$(VAR_DIR):
	@# Create var dir for certs
	mkdir -p $(VAR_DIR)

plugins:
	mkdir -p $(PLUGIN_INSTALL_DIR)
ifneq ("$(wildcard $(PLUGIN_DIR))", "")
	$(MAKE) -C $(PLUGIN_DIR) build DESTDIR=""
else
	@echo "Skipping Plugin compilation, '$(PLUGIN_DIR)' not found"
endif

agent: $(VENV)
	@# Build the infrastructure agent
	mkdir -p $(BUILD_EXE_DIR) $(INSTALLER_DIR)
	@# The cx_Freeze ssl hook copies $$SSL_CERT_FILE (else freeze_core's share/certs.pem, which still
	@# contains the eMudhra emSign ECC Root CA - G3) to bin/share/certs.pem on Linux. Ship certifi's
	@# bundle instead (OP-78155). The packages are built by the top-level Makefile, which does the same
	@# and then ships the file as a link to the host trust store.
	. $(VENV)/bin/activate && SSL_CERT_FILE="$$(python -c 'import certifi; print(certifi.where())')" python -m cx_Freeze build
	cp -r $(CX_FREEZE_DIR)/* $(BUILD_EXE_DIR)
ifeq ($(PLATFORM),linux)
	@# Fail the build if the frozen CA file is not certifi's bundle.
	. $(VENV)/bin/activate && cmp "$$(python -c 'import certifi; print(certifi.where())')" $(BUILD_EXE_DIR)/share/certs.pem
ifneq ($(_SHIP_PKCS11),)
	chmod +x scripts/bundle_pkcs11_provider.sh
	. $(VENV)/bin/activate && PYTHON=$(PYTHON) ./scripts/bundle_pkcs11_provider.sh $(BUILD_EXE_DIR)
endif
endif

ifneq ($(_SHIP_PKCS11),)
agent: check_freeze_openssl
endif

build: agent plugins $(AGENT_SERVICE_FILE) $(CFG) $(VAR_DIR)
	cp $(AGENT_SERVICE_FILE) $(INSTALLER_DIR)
	cp -rv $(PLUGIN_DIR)/out/perl $(PLUGIN_DIR)/out/plugins/* $(PLUGIN_INSTALL_DIR)

create-user:
	sudo ./create_user.sh

set-permission: create-user
	chown -R $(USER):$(GROUP) $(BASE_DIR)
	chmod -R 750 $(BUILD_EXE_DIR)
	chmod -R 550 $(PLUGIN_INSTALL_DIR)
	chmod -R 770 $(CFG_DIR)
	chmod -R 770 $(CFG_CUSTOM_DIR)
	chmod -R 770 $(VAR_DIR)
	chmod 440 $(INSTALLER_DIR)/$(AGENT_SERVICE_FILE)

tar: $(VENV) build set-permission
	@# Generate the tar file
	tar -cvzf $(TAR_FILE) $(BASE_DIR)

clean:
	@# Remove temporary files
	$(RM) -r .coverage htmlcov junit.xml .tox
	$(RM) -r $(AGENT_SERVICE_FILE)
	$(RM) -r $(BUILD_EXE_DIR)
	$(RM) -r $(CFG_DIR) $(CFG_CUSTOM_DIR)
	$(RM) -r $(VAR_DIR)
	$(RM) -r $(VENV)
	$(RM) -r $(TEST_CERTS)
ifneq ("$(wildcard $(PLUGIN_DIR))", "")
	$(MAKE) -C $(PLUGIN_DIR) clean
endif

.PHONY: all lint test agent build create-user set-permission install plugins clean tar check_python_version check_freeze_openssl
