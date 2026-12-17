"""
Direct TLS SAN (Subject Alternative Name) Certificate Scraper.
Connects to port 443 across discovered IP addresses and hosts, extracts
X.509 SSL/TLS certificates, and extracts hidden subdomains from the SAN extension
without relying on any external 3rd-party APIs.
"""
__author__ = "SubZero Community"

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
import socket
import ssl
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple


def _parse_asn1_length(data: bytes, offset: int) -> Tuple[int, int]:
    """Parses ASN.1 DER length field, returning (length, value_start_offset)."""
    if offset >= len(data):
        return 0, offset
    first = data[offset]
    if first < 0x80:
        return first, offset + 1
    num_bytes = first & 0x7F
    if num_bytes == 0 or offset + 1 + num_bytes > len(data):
        return 0, offset + 1
    length = int.from_bytes(data[offset + 1 : offset + 1 + num_bytes], "big")
    return length, offset + 1 + num_bytes


def extract_sans_from_der(der_bytes: bytes) -> Set[str]:
    """
    Parses raw DER X.509 certificate bytes and extracts dNSName entries
    from Subject Alternative Name (ASN.1 context tag 0x82).
    """
    names: Set[str] = set()
    if not der_bytes:
        return names

    # ASN.1 tag for dNSName in GeneralNames choice is context-specific primitive [2] (0x82)
    # Search for occurrences of \x82 followed by length
    idx = 0
    while True:
        pos = der_bytes.find(b"\x82", idx)
        if pos == -1 or pos + 1 >= len(der_bytes):
            break
        length, val_start = _parse_asn1_length(der_bytes, pos + 1)
        val_end = val_start + length
        if 0 < length <= 255 and val_end <= len(der_bytes):
            raw_name = der_bytes[val_start:val_end]
            try:
                decoded = raw_name.decode("ascii", errors="strict").strip().lower().rstrip(".")
                if re.match(r"^(\*\.)?[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)*$", decoded):
                    if "." in decoded:
                        names.add(decoded)
            except Exception:
                pass
        idx = pos + 1

    return names


def _read_der_tlv(data: bytes, offset: int) -> Tuple[Optional[int], int, int]:
    """Reads a single ASN.1 DER TLV header, returning (tag, content_start, content_end)."""
    if offset >= len(data):
        return None, offset, offset
    tag = data[offset]
    length, val_start = _parse_asn1_length(data, offset + 1)
    val_end = min(len(data), val_start + max(0, length))
    return tag, val_start, val_end


def _decode_asn1_string(tag: int, raw: bytes) -> str:
    """Decodes common ASN.1 X.509 string types safely."""
    try:
        if tag == 0x1E:  # BMPString
            return raw.decode("utf-16-be", errors="ignore").strip()
        return raw.decode("utf-8", errors="ignore").strip()
    except Exception:
        return ""


def _parse_x509_name(name_bytes: bytes) -> Dict[str, str]:
    """Extracts CN and O values from an X.509 DER Name SEQUENCE."""
    out: Dict[str, str] = {"cn": "", "o": "", "ou": ""}
    oid_map = {
        b"\x55\x04\x03": "cn",  # commonName
        b"\x55\x04\x0a": "o",   # organizationName
        b"\x55\x04\x0b": "ou",  # organizationalUnitName
    }
    pos = 0
    while pos < len(name_bytes):
        set_tag, set_start, set_end = _read_der_tlv(name_bytes, pos)
        if set_tag is None or set_end <= pos:
            break
        if set_tag == 0x31:  # RelativeDistinguishedName SET
            rpos = set_start
            while rpos < set_end:
                seq_tag, seq_start, seq_end = _read_der_tlv(name_bytes, rpos)
                if seq_tag is None or seq_end <= rpos:
                    break
                if seq_tag == 0x30:
                    oid_tag, oid_start, oid_end = _read_der_tlv(name_bytes, seq_start)
                    val_tag, val_start, val_end = _read_der_tlv(name_bytes, oid_end)
                    if oid_tag == 0x06 and val_tag in (0x0C, 0x13, 0x14, 0x16, 0x1E):
                        key = oid_map.get(name_bytes[oid_start:oid_end])
                        if key and not out[key]:
                            out[key] = _decode_asn1_string(val_tag, name_bytes[val_start:val_end])
                rpos = seq_end
        pos = set_end
    return out


def extract_cert_intel_from_der(der_bytes: bytes) -> Dict[str, Any]:
    """
    Extracts Issuer CN/O, Subject CN/O, and SANs from raw X.509 DER bytes using pure stdlib parsing.
    """
    info: Dict[str, Any] = {
        "issuer_cn": "",
        "issuer_org": "",
        "subject_cn": "",
        "subject_org": "",
        "sans": sorted(extract_sans_from_der(der_bytes)) if der_bytes else [],
    }
    if not der_bytes:
        return info

    cert_tag, cert_start, cert_end = _read_der_tlv(der_bytes, 0)
    if cert_tag != 0x30:
        return info
    tbs_tag, tbs_start, tbs_end = _read_der_tlv(der_bytes, cert_start)
    if tbs_tag != 0x30:
        return info

    pos = tbs_start
    field_tag, _, field_end = _read_der_tlv(der_bytes, pos)
    if field_tag == 0xA0:  # Optional explicit [0] version
        pos = field_end

    # TBS fields: serialNumber, signature, issuer, validity, subject
    seq_names: List[bytes] = []
    idx = 0
    while pos < tbs_end and idx < 6:
        ftag, fstart, fend = _read_der_tlv(der_bytes, pos)
        if ftag is None or fend <= pos:
            break
        if idx in (2, 4) and ftag == 0x30:
            seq_names.append(der_bytes[fstart:fend])
        pos = fend
        idx += 1

    if len(seq_names) >= 1:
        issuer = _parse_x509_name(seq_names[0])
        info["issuer_cn"] = issuer["cn"]
        info["issuer_org"] = issuer["o"] or issuer["ou"]
    if len(seq_names) >= 2:
        subject = _parse_x509_name(seq_names[1])
        info["subject_cn"] = subject["cn"]
        info["subject_org"] = subject["o"] or subject["ou"]
    return info


def inspect_host_tls_cert(
    target: str,
    server_hostname: str = "",
    port: int = 443,
    timeout: float = 2.5,
) -> Dict[str, Any]:
    """Connects over TLS and extracts Issuer/Subject/SAN certificate intelligence."""
    clean_target = (target or "").strip().rstrip(".")
    if not clean_target:
        return {"issuer_cn": "", "issuer_org": "", "subject_cn": "", "subject_org": "", "sans": []}

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
    except Exception:
        pass

    try:
        with socket.create_connection((clean_target, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sni = (server_hostname or "").strip() or (
                None if (":" in clean_target or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", clean_target)) else clean_target
            )
            with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if der:
                    return extract_cert_intel_from_der(der)
    except Exception:
        pass
    return {"issuer_cn": "", "issuer_org": "", "subject_cn": "", "subject_org": "", "sans": []}


def scrape_host_tls(
    target: str,
    target_domain: str,
    port: int = 443,
    timeout: float = 3.0
) -> Set[str]:
    """
    Connects to target:port via SSL/TLS, fetches the peer certificate in DER format,
    and returns discovered subdomains belonging to target_domain.
    """
    subdomains: Set[str] = set()
    clean_domain = target_domain.strip().lower().rstrip(".")
    target_clean = target.strip().rstrip(".")

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    # Set modern cipher suites including legacy fallbacks
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
    except Exception:
        pass

    try:
        with socket.create_connection((target_clean, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # Use SNI if target is hostname, otherwise connect directly
            server_hostname = target_clean if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", target_clean) else clean_domain
            with ctx.wrap_socket(sock, server_hostname=server_hostname) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if not der:
                    return subdomains

                raw_names = extract_sans_from_der(der)
                for name in raw_names:
                    # Strip leading wildcard *. if present
                    clean_name = name[2:] if name.startswith("*.") else name
                    if clean_name == clean_domain or clean_name.endswith("." + clean_domain):
                        if clean_name != clean_domain:
                            subdomains.add(clean_name)
    except Exception:
        pass

    return subdomains


def scrape_tls_sans(
    targets: Iterable[str],
    target_domain: str,
    port: int = 443,
    ports: Optional[Iterable[int]] = None,
    max_workers: int = 20,
    timeout: float = 3.0
) -> Set[str]:
    """
    Scrapes TLS SAN certificates in parallel across a list of IPs and hosts,
    optionally across multiple ports (e.g. 443, 8443).
    Returns all validated subdomains belonging to target_domain.
    """
    unique_targets = list(set(t.strip() for t in targets if t and t.strip()))
    if not unique_targets:
        return set()

    probe_ports = list(ports) if ports is not None else [port]
    tasks = [(target, p) for target in unique_targets for p in probe_ports]

    found_subs: Set[str] = set()
    workers = min(len(tasks), max_workers) or 1

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(scrape_host_tls, target, target_domain, p, timeout): (target, p)
            for target, p in tasks
        }
        for future in as_completed(futures):
            try:
                res = future.result()
                if res:
                    found_subs.update(res)
            except Exception:
                pass

    return found_subs

