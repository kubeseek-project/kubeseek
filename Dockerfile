# KubeSeek image: the kubeseek CLI with scenario-engine, kubeseek-collector
# and action-recommendation beside it (the CLI finds them in its own
# folder), the dashboard's API server kubeseek-server with its runner
# kubeseek-runner, and the dashboard's static files. The server evaluates and
# exports through the kubeseek CLI next to it. Scenario definitions, contracts and report templates are
# embedded in the binaries.
#
#   docker build --build-arg VERSION=$(git describe --always) -t kubeseek:dev .
#
# The entrypoint is kubeseek; the dashboard runs /usr/local/bin/kubeseek-server
# (its --dashboard defaults to KUBESEEK_DASHBOARD, set below). Each Go module
# builds on its own (GOWORK=off; the modules reach contracts and scenarios
# through replace directives), so the build context holds only those modules
# and the dashboard's sources (.dockerignore). Module and npm downloads need
# the Go module proxy and the npm registry, or GOPROXY/GOFLAGS=-mod=mod and an
# npm registry of your own.

ARG GO_VERSION=1.27.4
ARG NODE_VERSION=22

FROM node:${NODE_VERSION} AS dashboard
WORKDIR /src
COPY dashboard/frontend/package.json dashboard/frontend/package-lock.json ./
RUN npm ci
COPY dashboard/frontend/ ./
RUN npm run build

FROM golang:${GO_VERSION} AS build
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ENV GOWORK=off CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH}
WORKDIR /src
COPY contracts/ contracts/
COPY scenarios/ scenarios/
COPY engine/ engine/
COPY collector/ collector/
COPY recommend/ recommend/
COPY server/ server/
COPY cli/ cli/
RUN go -C engine build -trimpath -ldflags '-s -w' -o /out/scenario-engine ./cmd/scenario-engine \
 && go -C collector build -trimpath -ldflags '-s -w' -o /out/kubeseek-collector ./cmd/kubeseek-collector \
 && go -C recommend build -trimpath -ldflags '-s -w' -o /out/action-recommendation ./cmd/action-recommendation \
 && go -C server build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" -o /out/ ./cmd/kubeseek-server ./cmd/kubeseek-runner \
 && go -C cli build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/kubeseek ./cmd/kubeseek

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/ /usr/local/bin/
COPY --from=dashboard /src/dist/ /usr/local/share/kubeseek/dashboard/
ENV KUBESEEK_DASHBOARD=/usr/local/share/kubeseek/dashboard
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/kubeseek"]
