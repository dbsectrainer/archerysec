# Kali Linux

Kali Linux is **not a supported deployment platform** for ArcherySec 2.1.
Supported production deployments are Linux containers (Docker Compose, or
Helm in Phase 3); macOS is supported for development only.

If you need ArcherySec on a Kali host, run the Compose stack from the
[quickstart](quickstart.md). Do not install the application directly into the
Kali system Python environment: it requires Python 3.12 and pinned
dependencies that may conflict with distribution packages.

Scanner tools (ZAP, Nmap, Nikto, SSLScan) can still be run from Kali against
targets you are authorized to test, and their reports imported through
**Report Upload**.
