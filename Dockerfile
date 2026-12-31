# Temporary backport of the released Trivy v0.77.0. The official binary
# predates Go 1.27.5 and x/net v0.64.0; remove this stage when upstream releases
# a security-fixed version. Keep source, checksums and module upgrades pinned.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS trivy
ARG TARGETARCH
WORKDIR /src
ADD --checksum=sha256:ddcc9afd174672a7eabb56c2233f374faffdf1af8800ee4e2cf8dcc38a16501b https://codeload.github.com/aquasecurity/trivy/tar.gz/4443afacf0ed5869ea54462418ba06d9aaecdc0d /tmp/trivy.tar.gz
RUN tar -xzf /tmp/trivy.tar.gz --strip-components=1 -C /src \
    && rm /tmp/trivy.tar.gz
ENV GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod edit -require=golang.org/x/crypto@v0.60.0 -require=golang.org/x/net@v0.64.0 \
    && printf '%s\n' \
    'golang.org/x/crypto v0.60.0 h1:ZZMKc4TJTB73XU6H3cfAlI5bOWTnn47DUwAop52Vv/I=' \
    'golang.org/x/crypto v0.60.0/go.mod h1:NhOHI5RBk/SM9yMD4GtHS6kNo+dnvAWYDXffMinM6+U=' \
    'golang.org/x/net v0.64.0 h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=' \
    'golang.org/x/net v0.64.0/go.mod h1:gOcQcV4PHo2QhD63hJ2d6hB5KrznRWNqYXmFsfIVSWc=' >> go.sum \
    && mkdir -p /out \
    && CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH}" go build -mod=readonly -buildvcs=false -trimpath \
      -ldflags="-s -w -extldflags '-static' -X github.com/aquasecurity/trivy/pkg/version/app.ver=0.77.0-shurshun-backport.1" \
      -o /out/trivy ./cmd/trivy \
    && go mod verify

# Use one pinned interpreter base for both stages; copied venvs require
# matching Python ABI and library paths.
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS python-base
FROM python-base AS build
COPY --from=ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f /uv /uvx /usr/local/bin/
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

# Reuse the same interpreter base without shipping uv in the final image.
FROM python-base
COPY --from=trivy /out/trivy /usr/local/bin/trivy
COPY --from=trivy /src/LICENSE /usr/local/share/doc/trivy/LICENSE
COPY --from=trivy /src/NOTICE /usr/local/share/doc/trivy/NOTICE
COPY --from=build /app/.venv /app/.venv

# The app runs from its venv. The image's own pip is unused and ships
# vendored packages with their own CVEs.
RUN python -m pip uninstall --yes --root-user-action=ignore pip
ENV PATH=/app/.venv/bin:$PATH
USER 65534:65534
ENTRYPOINT ["vuln-tracker"]
