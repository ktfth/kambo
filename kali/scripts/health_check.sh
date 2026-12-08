#!/bin/sh
# Fails (exit 1) when any binary the Kambo tools call is missing.
# Keep this list in sync with REQUIRED_BINARIES in src/kambo/tools/scope_tool.py.
missing=0
for bin in subfinder httpx katana gau nmap ffuf arjun nuclei sqlmap dig trufflehog interactsh-client timeout pkill; do
    if command -v "$bin" >/dev/null 2>&1; then
        echo "[ok]      $bin"
    else
        echo "[MISSING] $bin"
        missing=1
    fi
done
for list in /usr/share/seclists/Discovery/Web-Content/common.txt \
            /usr/share/seclists/Passwords/scraped-JWT-secrets.txt; do
    if [ -f "$list" ]; then echo "[ok]      $list"; else echo "[MISSING] $list"; missing=1; fi
done
exit $missing
