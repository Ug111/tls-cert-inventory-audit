import csv
import socket
import ssl
import sys
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

LEGACY_CURVES = {"secp256r1", "prime256v1"}
PREFERRED_CURVES = {"secp384r1", "secp521r1"}


def inspect_domain(domain: str, port: int = 443, timeout: int = 8) -> dict:
    checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    context = context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.maximum_version = ssl.TLSVersion.TLSv1_2 


    try:
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls_sock:
                der_cert = tls_sock.getpeercert(binary_form=True)
    except Exception as exc:
        return {
            "domain": domain,
            "checked_utc": checked_at,
            "key_type": "ERROR",
            "curve_or_bits": "",
            "expires_utc": "",
            "audit_status": f"UNREACHABLE: {type(exc).__name__}",
        }

    cert = x509.load_der_x509_certificate(der_cert)
    pub_key = cert.public_key()
    expires = cert.not_valid_after_utc.strftime("%Y-%m-%d")

    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        curve = pub_key.curve.name
        key_type = "EC"
        detail = curve
        if curve in LEGACY_CURVES:
            status = "FLAG_CLASSICAL_ECC_P256"
        elif curve in PREFERRED_CURVES:
            status = "OK_STRONGER_CURVE"
        else:
            status = "REVIEW_OTHER_CURVE"
    elif isinstance(pub_key, rsa.RSAPublicKey):
        key_type = "RSA"
        detail = str(pub_key.key_size)
        status = "REVIEW_RSA_KEY"
    else:
        key_type = type(pub_key).__name__
        detail = "unknown"
        status = "REVIEW_OTHER_KEY"

    return {
        "domain": domain,
        "checked_utc": checked_at,
        "key_type": key_type,
        "curve_or_bits": detail,
        "expires_utc": expires,
        "audit_status": status,
    }


def main() -> None:
    domains = sys.argv[1:]
    if not domains:
        print("Usage: python3 audit_tls_curves.py <domain1> [domain2 ...]")
        sys.exit(1)

    rows = [inspect_domain(d.strip()) for d in domains if d.strip()]
    output_file = "tls_curve_audit.csv"
    fieldnames = [
        "domain",
        "checked_utc",
        "key_type",
        "curve_or_bits",
        "expires_utc",
        "audit_status",
    ]

    with open(output_file, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    for row in rows:
        print(f"{row['domain']}: {row['key_type']} ({row['curve_or_bits']}) -> {row['audit_status']}")
    print(f"\nSaved audit report to {output_file}")


if __name__ == "__main__":
    main()
