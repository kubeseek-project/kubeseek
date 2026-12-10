# Build the kubeseek CLI and the tools it runs into bin/ (needs Go and the root go.work).
# Same command without make: see README.md.
.PHONY: build build-server build-mcp install uninstall

build:
	go build -o bin/ ./engine/cmd/scenario-engine ./collector/cmd/kubeseek-collector ./recommend/cmd/action-recommendation ./cli/cmd/kubeseek

# API server and evaluation runner for the dashboard (dashboard/README.md for the web UI).
build-server:
	go build -o bin/ ./server/cmd/kubeseek-server ./server/cmd/kubeseek-runner

# MCP server and SIEM rule generator (mcp/README.md). MCP_VERSION is the generator
# version written into generated rules; rule ids do not depend on it.
MCP_VERSION ?= dev
build-mcp:
	go build -ldflags "-X github.com/kubeseek-project/kubeseek/mcp/internal/version.Generator=$(MCP_VERSION)" -o bin/ ./mcp/cmd/kubeseek-mcp

# Copy what make built into $(DESTDIR)$(BINDIR), so `kubeseek` runs by name:
#   make && sudo make install
#   make install PREFIX=$HOME/.local      (no sudo)
# kubeseek runs the other three from its own folder, so all four go together.
# The server and MCP binaries are copied too when build-server or build-mcp made
# them. install does not build: run make as yourself first, not under sudo.
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
CLI_TOOLS := kubeseek scenario-engine kubeseek-collector action-recommendation
EXTRA_TOOLS := kubeseek-server kubeseek-runner kubeseek-mcp

install:
	@for f in $(CLI_TOOLS); do \
		[ -f "bin/$$f" ] || { echo "bin/$$f not found: run make first (without sudo)" >&2; exit 1; }; \
	done
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 0755 $(addprefix bin/,$(CLI_TOOLS)) "$(DESTDIR)$(BINDIR)/"
	@for f in $(EXTRA_TOOLS); do \
		if [ -f "bin/$$f" ]; then install -m 0755 "bin/$$f" "$(DESTDIR)$(BINDIR)/" && echo "installed $$f"; fi; \
	done
	@case ":$$PATH:" in *":$(BINDIR):"*) ;; *) echo "$(BINDIR) is not on PATH: add it, e.g. export PATH=\"$(BINDIR):\$$PATH\"" ;; esac

uninstall:
	@for f in $(CLI_TOOLS) $(EXTRA_TOOLS); do rm -f "$(DESTDIR)$(BINDIR)/$$f"; done
