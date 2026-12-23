"""
Direct TLS SAN (Subject Alternative Name) Certificate Scraper.
Connects to port 443 across discovered IP addresses and hosts, parses X.509 DER
certificates strictly per ASN.1 TBSCertificate -> Extensions -> OID 2.5.29.17 (SAN),
and extracts hidden subdomains without relying on any external 3rd-party APIs.
"""
__author__ = "SubZero Community"

from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import re
import socket
import ssl
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from enumerator.net_safety import is_ip_literal, is_public_global_ip

# X.509 v3 Subject Alternative Name extension OID (2.5.29.17)
_SAN_OID = b"\x55\x1d\x11"
_DNS_NAME_RE = re.compile(
    r"^(\*\.)?[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+$"
)


def _parse_asn1_length(data: bytes, offset: int) -> Tuple[int, int]:
    """Parses ASN.1 DER length field, returning (-1, offset) on invalid/indefinite/truncated length."""
    if offset >= len(data):
        return -1, offset
    first = data[offset]
    if first < 0x80:
        return first, offset + 1
    num_bytes = first & 0x7F
    if num_bytes == 0 or offset + 1 + num_bytes > len(data):
        return -1, offset
    length = int.from_bytes(data[offset + 1 : offset + 1 + num_bytes], "big")
    if offset + 1 + num_bytes + length > len(data):
        return -1, offset
    return length, offset + 1 + num_bytes


def _read_der_tlv(data: bytes, offset: int) -> Tuple[Optional[int], int, int]:
    """Reads a single ASN.1 DER TLV header, returning (tag, content_start, content_end)."""
    if offset >= len(data):
        return None, offset, offset
    tag = data[offset]
    length, val_start = _parse_asn1_length(data, offset + 1)
    if length < 0:
        return None, offset, offset
    val_end = val_start + length
    return tag, val_start, val_end


def _extract_sans_from_extensions_bytes(ext_seq_bytes: bytes) -> Set[str]:
    """Walks X.509 Extensions SEQUENCE looking strictly for OID 2.5.29.17 (SAN) dNSName entries."""
    names: Set[str] = set()
    pos = 0
    while pos < len(ext_seq_bytes):
        etag, estart, eend = _read_der_tlv(ext_seq_bytes, pos)
        if etag is None or eend <= pos:
            break
        if etag == 0x30:  # Extension SEQUENCE
            oid_tag, oid_start, oid_end = _read_der_tlv(ext_seq_bytes, estart)
            if oid_tag == 0x06 and ext_seq_bytes[oid_start:oid_end] == _SAN_OID:
                # Optional critical BOOLEAN (0x01) followed by extnValue OCTET STRING (0x04)
                val_pos = oid_end
                next_tag, next_start, next_end = _read_der_tlv(ext_seq_bytes, val_pos)
                if next_tag == 0x01:
                    val_pos = next_end
                    next_tag, next_start, next_end = _read_der_tlv(ext_seq_bytes, val_pos)
                if next_tag == 0x04:
                    gn_tag, gn_start, gn_end = _read_der_tlv(ext_seq_bytes, next_start)
                    if gn_tag == 0x30:  # GeneralNames SEQUENCE
                        gpos = gn_start
                        while gpos < gn_end:
                            gtag, gstart, gend = _read_der_tlv(ext_seq_bytes, gpos)
                            if gtag is None or gend <= gpos:
                                break
                            if gtag == 0x82:  # dNSName [2] IMPLICIT IA5String
                                raw_name = ext_seq_bytes[gstart:gend]
                                try:
                                    decoded = raw_name.decode("ascii", errors="strict").strip().lower().rstrip(".")
                                    if 0 < len(decoded) <= 253 and _DNS_NAME_RE.match(decoded):
                                        names.add(decoded)
                                except UnicodeDecodeError:
                                    pass
                            gpos = gend
        pos = eend
    return names


def extract_sans_from_der(der_bytes: bytes) -> Set[str]:
    """
    Strictly parses X.509 DER TBSCertificate -> [3] Extensions -> OID 2.5.29.17 (SAN)
    and extracts dNSName entries (never scans unrelated signature/key bytes for 0x82).
    """
    if not der_bytes:
        return set()

    cert_tag, cert_start, cert_end = _read_der_tlv(der_bytes, 0)
    if cert_tag != 0x30:
        return set()
    tbs_tag, tbs_start, tbs_end = _read_der_tlv(der_bytes, cert_start)
    if tbs_tag != 0x30:
        return set()

    pos = tbs_start
    while pos < tbs_end:
        ftag, fstart, fend = _read_der_tlv(der_bytes, pos)
        if ftag is None or fend <= pos:
            break
        if ftag == 0xA3:  # Explicit [3] extensions wrapper
            seq_tag, seq_start, seq_end = _read_der_tlv(der_bytes, fstart)
            if seq_tag == 0x30:
                return _extract_sans_from_extensions_bytes(der_bytes[seq_start:seq_end])
        pos = fend
    return set()


def _decode_asn1_string(tag: int, raw: bytes) -> str:
    """Decodes common ASN.1 X.509 string types safely."""
    try:
        if tag == 0x1E:  # BMPString (UTF-16-BE)
            return raw.decode("utf-16-be", errors="ignore").strip()
        if tag == 0x1C:  # UniversalString (UTF-32-BE)
            return raw.decode("utf-32-be", errors="ignore").strip()
        if tag == 0x14:  # TeletexString / T61String
            return raw.decode("latin-1", errors="ignore").strip()
        return raw.decode("utf-8", errors="ignore").strip()
    except Exception:
        return ""


def _parse_x509_name(name_bytes: bytes) -> Dict[str, str]:
    """Extracts CN, O, and OU values from an X.509 DER Name SEQUENCE."""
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
                    if oid_tag == 0x06 and val_tag in (0x0C, 0x13, 0x14, 0x16, 0x1C, 0x1E):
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

    # TBS fields: serialNumber(0), signature(1), issuer(2), validity(3), subject(4)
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


def _safe_sni_hostname(candidate: str) -> Optional[str]:
    """Ensures RFC 6066 §3 compliance: never send IPv4/IPv6 literals as TLS SNI."""
    clean = (candidate or "").strip().rstrip(".")
    if not clean or is_ip_literal(clean):
        return None
    return clean


def _connect_and_get_der(clean_target: str, port: int, sni: Optional[str], timeout: float) -> Optional[bytes]:
    """Connects over TLS (retrying @SECLEVEL=1 only on handshake failure) and returns DER cert bytes."""
    for use_legacy in (False, True):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if use_legacy:
            try:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
            except Exception:
                return None
        try:
            with socket.create_connection((clean_target, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                    return ssock.getpeercert(binary_form=True)
        except ssl.SSLError:
            if not use_legacy:
                continue
            return None
        except Exception:
            return None
    return None


def inspect_host_tls_cert(
    target: str,
    server_hostname: str = "",
    port: int = 443,
    timeout: float = 2.5,
) -> Dict[str, Any]:
    """Connects over TLS and extracts Issuer/Subject/SAN certificate intelligence."""
    empty = {"issuer_cn": "", "issuer_org": "", "subject_cn": "", "subject_org": "", "sans": []}
    clean_target = (target or "").strip().rstrip(".")
    if not clean_target:
        return empty
    if clean_target.startswith("[") and clean_target.endswith("]"):
        clean_target = clean_target[1:-1]
    if is_ip_literal(clean_target) and not is_public_global_ip(clean_target):
        return empty

    sni = _safe_sni_hostname(server_hostname) or _safe_sni_hostname(clean_target)
    der = _connect_and_get_der(clean_target, port, sni, timeout)
    if der:
        return extract_cert_intel_from_der(der)
    return empty


def scrape_host_tls(
    target: str,
    target_domain: str,
    port: int = 443,
    timeout: float = 3.0,
) -> Set[str]:
    """
    Connects to target:port via SSL/TLS, fetches the peer certificate in DER format,
    and returns discovered subdomains belonging to target_domain.
    """
    subdomains: Set[str] = set()
    clean_domain = (target_domain or "").strip().lower().rstrip(".")
    target_clean = (target or "").strip().rstrip(".")
    if target_clean.startswith("[") and target_clean.endswith("]"):
        target_clean = target_clean[1:-1]
    if not target_clean or not clean_domain:
        return subdomains
    if is_ip_literal(target_clean) and not is_public_global_ip(target_clean):
        return subdomains

    sni = _safe_sni_hostname(target_clean) or _safe_sni_hostname(clean_domain)
    der = _connect_and_get_der(target_clean, port, sni, timeout)
    if not der:
        return subdomains

    for name in extract_sans_from_der(der):
        clean_name = name[2:] if name.startswith("*.") else name
        if clean_name.endswith("." + clean_domain) and clean_name != clean_domain:
            subdomains.add(clean_name)
    return subdomains


def scrape_tls_sans(
    targets: Iterable[str],
    target_domain: str,
    port: int = 443,
    ports: Optional[Iterable[int]] = None,
    max_workers: int = 20,
    timeout: float = 3.0,
) -> Set[str]:
    """
    Scrapes TLS SAN certificates in parallel across a list of IPs and hosts,
    optionally across multiple ports (e.g. 443, 8443).
    """
    unique_targets = list(dict.fromkeys(t.strip() for t in targets if t and t.strip()))
    if not unique_targets:
        return set()

    probe_ports = list(ports) if ports is not None else [port]
    tasks = [(target, p) for target in unique_targets for p in probe_ports]

    found_subs: Set[str] = set()
    workers = max(1, min(len(tasks), max_workers))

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
