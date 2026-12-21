# tls-cert-inventory-audit

Lightweight Python script that inspects leaf TLS certificates on port 443, checks elliptic curves (secp256r1 / P-256 vs. secp384r1 / P-384), records expiry dates, and exports tls_curve_audit.csv.

## Requirements
- Python 3.10+
- cryptography (sudo apt install -y python3-cryptography)

## Usage
python3 audit_tls_curves.py example.com cloudflare.com github.com

## Known Limitations
- Caps the probe at TLS 1.2 (ssl.TLSVersion.TLSv1_2) to avoid middlebox resets seen on larger TLS 1.3 ClientHello packets.
- Inspects only the leaf certificate presented on port 443.
