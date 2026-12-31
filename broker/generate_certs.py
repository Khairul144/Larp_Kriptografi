"""Generate local CA and Mosquitto server TLS certificates for ESP32-S3 RFID experiments."""

from __future__ import annotations

import argparse
import datetime
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


DEFAULT_LAN_IPS = "172.30.244.154,192.168.18.9"


def _generate_rsa_key(key_size: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def _write_pem(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def generate_certificates(certs_dir: Path, lan_ips_csv: str) -> None:
    lan_ips = [ip.strip() for ip in lan_ips_csv.split(",") if ip.strip()]
    primary_ip = lan_ips[0] if lan_ips else "127.0.0.1"
    now = datetime.datetime.now(datetime.timezone.utc)

    # 1. Local Root CA (RSA-2048, SHA-256, 10 years)
    ca_key = _generate_rsa_key(2048)
    ca_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Jawa Tengah"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "Cilacap"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "UAS Kriptografi IoT Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, "ESP32-S3 RFID Local CA"),
        ]
    )
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ca_ski, critical=False)
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    # 2. Mosquitto Server Certificate (RSA-2048, SHA-256, 3 years)
    server_key = _generate_rsa_key(2048)
    server_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Jawa Tengah"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "Cilacap"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "UAS Kriptografi IoT Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, primary_ip),
        ]
    )
    san_entries: list[x509.GeneralName] = [
        x509.IPAddress(ipaddress.ip_address(ip)) for ip in lan_ips
    ] + [
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        x509.DNSName("localhost"),
    ]
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_subject)
        .issuer_name(ca_subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1095))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    ca_key_pem = ca_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    ca_cert_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    server_key_pem = server_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    server_cert_pem = server_cert.public_bytes(serialization.Encoding.PEM)

    _write_pem(certs_dir / "ca.key", ca_key_pem)
    _write_pem(certs_dir / "ca.crt", ca_cert_pem)
    _write_pem(certs_dir / "server.key", server_key_pem)
    _write_pem(certs_dir / "server.crt", server_cert_pem)

    ca_cert_header = (
        "#pragma once\n"
        "#include <pgmspace.h>\n\n"
        "// Root CA Certificate untuk verifikasi TLS Mosquitto Broker pada ESP32-S3\n"
        "const char CA_CERT[] PROGMEM = R\"EOF(\n"
        f"{ca_cert_pem.decode('utf-8').strip()}\n"
        ")EOF\";\n"
    )
    _write_pem(certs_dir / "ca_cert.h", ca_cert_header.encode("utf-8"))

    _print_summary("CA Certificate (ca.crt)", ca_cert, certs_dir / "ca.crt")
    _print_summary("Server Certificate (server.crt)", server_cert, certs_dir / "server.crt", san_entries)
    print(f"Exported ESP32 header: {certs_dir / 'ca_cert.h'}")


def _print_summary(
    title: str,
    cert: x509.Certificate,
    path: Path,
    sans: list[x509.GeneralName] | None = None,
) -> None:
    pub_key = cert.public_key()
    key_size = getattr(pub_key, "key_size", "N/A")
    fp = cert.fingerprint(hashes.SHA256()).hex(":").upper()
    print("=" * 72)
    print(f"{title} -> {path}")
    print(f"  Subject           : {cert.subject.rfc4514_string()}")
    print(f"  Issuer            : {cert.issuer.rfc4514_string()}")
    print(f"  Serial Number     : {hex(cert.serial_number)}")
    print(f"  Public Key        : RSA-{key_size}")
    print(f"  Signature Alg     : {cert.signature_hash_algorithm.name.upper()}withRSA")
    print(f"  Valid From (UTC)  : {cert.not_valid_before_utc.isoformat()}")
    print(f"  Valid Until (UTC) : {cert.not_valid_after_utc.isoformat()}")
    if sans:
        san_text = ", ".join(str(item.value) for item in sans)
        print(f"  Subject Alt Names : {san_text}")
    print(f"  SHA-256 Fingerpr. : {fp}")
    print("=" * 72)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate CA and Server TLS certificates for Mosquitto.")
    parser.add_argument("--ip", default=DEFAULT_LAN_IPS, help=f"Comma-separated LAN IPv4s for server SAN (default: {DEFAULT_LAN_IPS})")
    args = parser.parse_args()

    certs_dir = Path(__file__).resolve().parent / "certs"
    generate_certificates(certs_dir, args.ip)


if __name__ == "__main__":
    main()
