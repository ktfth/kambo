# Kambo tool container — only what the tools in src/kambo/tools call.
#
# Stage 1 builds the Go tools with `go install`, so every binary has the name
# the code expects (Kali's apt ships httpx as `httpx-toolkit`, for example).
FROM golang:1.24-bookworm AS gotools
ENV CGO_ENABLED=0 GOTOOLCHAIN=auto
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
 && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
 && go install github.com/projectdiscovery/katana/cmd/katana@latest \
 && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
 && go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest \
 && go install github.com/lc/gau/v2/cmd/gau@latest

FROM kalilinux/kali-last-release

RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap ffuf sqlmap arjun seclists \
        bind9-dnsutils procps coreutils \
        ca-certificates curl git python3 \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

COPY --from=gotools /go/bin/ /usr/local/bin/

# trufflehog's documented installer (its module cannot be `go install`ed).
RUN curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
        | sh -s -- -b /usr/local/bin

# Templates baked in so the first scan does not depend on a download.
RUN nuclei -update-templates -silent || nuclei -ut -silent

COPY scripts/health_check.sh /usr/local/bin/kambo-health
RUN chmod +x /usr/local/bin/kambo-health \
 && mkdir -p /output /tmp/kambo /wordlists/custom \
 && kambo-health

WORKDIR /output
CMD ["sleep", "infinity"]
