"""
ASN and RDAP Intelligence & Enrichment Layer.
Provides network ownership signals without equating ASN ownership to WAF confirmation.
Caches lookups per-IP and handles conflicts and graceful failure.
"""
from functools import lru_cache
import ipaddress
import logging
import threading
from typing import Any, Dict, List, Optional, Tuple

import dns.resolver
import requests
import urllib3

from enumerator.intelligence.config import GLOBAL_CONFIG, IntelligenceConfig
from enumerator.intelligence.registry import PROVIDER_REGISTRY

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
logger = logging.getLogger("subzero.intel.asn")

_NON_ROUTABLE_SPECIAL_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("2001:db8::/32"),
)

_ASN_ORG_PROVIDER_HINTS: Tuple[Tuple[str, str], ...] = (
    ("cloudflarenet", "Cloudflare WAF"),
    ("cloudflare", "Cloudflare WAF"),
    ("akamai", "Akamai App & API Protector"),
    ("incapsula", "Imperva WAF"),
    ("imperva", "Imperva WAF"),
    ("fastly", "Fastly CDN"),
    ("sucuri", "Sucuri WAF"),
    ("ddos-guard", "DDoS-Guard"),
    ("edgecast", "Edgio WAF"),
    ("stackpath", "StackPath WAF"),
    ("highwinds", "StackPath WAF"),
    ("gcore", "Gcore CDN / WAF"),
    ("qrator", "Qrator WAF / DDoS"),
    ("stormwall", "StormWall WAF / DDoS"),
    ("cdn77", "CDN77"),
    ("datacamp", "CDN77"),
    ("cachefly", "CacheFly CDN"),
    ("yotta", "Yotta Cloud (India)"),
    ("ctrls", "CtrlS / Cloud4C (India)"),
    ("cloud4c", "CtrlS / Cloud4C (India)"),
    ("e2e networks", "E2E Networks Cloud (India)"),
    ("esds", "ESDS eNlight Cloud (India)"),
    ("sify", "Sify Cloud / Technologies (India)"),
    ("national informatics", "NIC MeghRaj / Govt Cloud (India)"),
    ("softlayer", "IBM Cloud / SoftLayer"),
    ("ionos", "IONOS (1&1)"),
    ("leaseweb", "Leaseweb"),
    ("hostinger", "Hostinger"),
    ("upcloud", "UpCloud"),
    ("fly.io", "Fly.io Edge"),
    ("rackspace", "Rackspace Cloud"),
)


def _extract_rdap_org(data: Any) -> str:
    """Extracts human-readable registrant organization and netname from an RDAP IP JSON payload."""
    if not isinstance(data, dict):
        return ""
    net_name = str(data.get("name") or "").strip()
    handle = str(data.get("handle") or "").strip()

    preferred_orgs: List[str] = []
    other_orgs: List[str] = []

    def _walk_entities(entities: Any, depth: int = 0) -> None:
        if depth > 2 or not isinstance(entities, list):
            return
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            roles = {str(r).lower() for r in (ent.get("roles") or [])}
            is_pref = bool(roles & {"registrant", "administrative", "owner"})
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for prop in vcard[1]:
                    if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() in ("fn", "org"):
                        val = prop[3]
                        if isinstance(val, list):
                            val = " ".join(str(x) for x in val if x)
                        text = str(val or "").strip()
                        if text and "@" not in text:
                            target_list = preferred_orgs if is_pref else other_orgs
                            if text not in target_list:
                                target_list.append(text)
            _walk_entities(ent.get("entities"), depth + 1)

    _walk_entities(data.get("entities"))
    org_name = (preferred_orgs or other_orgs or [""])[0]
    if org_name and net_name and net_name.lower() not in org_name.lower():
        return f"{org_name} ({net_name})"
    return org_name or net_name or handle


def _build_asn_provider_map() -> Dict[int, List[str]]:
    mapping: Dict[int, List[str]] = {}
    for name, meta in PROVIDER_REGISTRY.items():
        for asn in meta.asns:
            mapping.setdefault(asn, []).append(name)
    return mapping


# Build reverse ASN -> Provider Name lookup table from registry
ASN_TO_PROVIDERS: Dict[int, List[str]] = _build_asn_provider_map()


def _parse_public_routable_ip(ip_str: str) -> Optional[ipaddress._BaseAddress]:
    """Parses IP and returns object only if it is globally routable (skips private/RFC5737 test nets)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    if not ip_obj.is_global:
        return None
    for net in _NON_ROUTABLE_SPECIAL_NETS:
        if ip_obj.version == net.version and ip_obj in net:
            return None
    return ip_obj


def _cymru_origin_qname(ip_obj: ipaddress._BaseAddress) -> str:
    """Formats reverse DNS query name for Team Cymru IP-to-ASN TXT lookup."""
    if ip_obj.version == 4:
        return ".".join(reversed(ip_obj.exploded.split("."))) + ".origin.asn.cymru.com"
    nibbles = ip_obj.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"


_COUNTRY_NAMES: Dict[str, str] = {
    "US": "United States", "GB": "United Kingdom", "IN": "India", "DE": "Germany",
    "FR": "France", "AE": "United Arab Emirates", "SG": "Singapore", "JP": "Japan",
    "NL": "Netherlands", "AU": "Australia", "CA": "Canada", "BR": "Brazil",
    "CN": "China", "KR": "South Korea", "HK": "Hong Kong", "TW": "Taiwan",
    "CH": "Switzerland", "SE": "Sweden", "NO": "Norway", "FI": "Finland",
    "DK": "Denmark", "IE": "Ireland", "IT": "Italy", "ES": "Spain",
    "PT": "Portugal", "PL": "Poland", "BE": "Belgium", "AT": "Austria",
    "CZ": "Czechia", "RO": "Romania", "UA": "Ukraine", "RU": "Russia",
    "TR": "Turkey", "SA": "Saudi Arabia", "QA": "Qatar", "BH": "Bahrain",
    "KW": "Kuwait", "OM": "Oman", "EG": "Egypt", "ZA": "South Africa",
    "IL": "Israel", "ID": "Indonesia", "MY": "Malaysia", "TH": "Thailand",
    "VN": "Vietnam", "PH": "Philippines", "NZ": "New Zealand", "MX": "Mexico",
    "AR": "Argentina", "CL": "Chile", "CO": "Colombia", "EU": "European Union",
}


def country_info_from_code(code: str) -> Tuple[str, str, str]:
    """Converts ISO 2-letter country code into (country_name, iso_code, emoji_flag)."""
    cc = (code or "").strip().upper()
    if len(cc) != 2 or not cc.isascii() or not cc.isalpha():
        return ("Global", "GL", "🌐")
    flag = chr(0x1F1E6 + ord(cc[0]) - 65) + chr(0x1F1E6 + ord(cc[1]) - 65)
    name = _COUNTRY_NAMES.get(cc, cc)
    return (name, cc, flag)


_PUBLIC_CYMRU_NAMESERVERS: Tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9")


def _prioritize_cymru_nameservers(nameservers: List[Any]) -> List[Any]:
    """Places public anycast resolvers ahead of local/private resolvers for Team Cymru TXT queries."""
    public_ns: List[Any] = []
    private_or_other: List[Any] = []
    for ns in nameservers:
        if not isinstance(ns, str):
            private_or_other.append(ns)
            continue
        try:
            if ipaddress.ip_address(ns).is_global:
                public_ns.append(ns)
            else:
                private_or_other.append(ns)
        except ValueError:
            private_or_other.append(ns)

    ordered: List[Any] = []
    for candidate in [*public_ns, *_PUBLIC_CYMRU_NAMESERVERS, *private_or_other]:
        if candidate not in ordered:
            ordered.append(candidate)
    return ordered


def _extract_txt_record(rdata: Any) -> str:
    strings = getattr(rdata, "strings", None)
    if strings:
        return "".join(s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in strings)
    return str(rdata).strip().strip('"')


class AsnRdapService:
    """
    Enriches IP addresses with Autonomous System (ASN) and RDAP metadata.
    Treats ASN as supporting network evidence, never definitive WAF proof.
    """

    def __init__(self, config: Optional[IntelligenceConfig] = None, session: Optional[requests.Session] = None):
        self.config = config or GLOBAL_CONFIG
        self.session = session or requests.Session()
        self._lock = threading.Lock()
        self._memory_cache: Dict[str, Dict[str, Any]] = {}
        self._live_queried: set = set()
        self._rdap_queried: set = set()
        self._asn_org_cache: Dict[int, str] = {}

    def get_providers_for_asn(self, asn: Optional[int], asn_org: str = "") -> List[str]:
        """Returns verified providers associated with an Autonomous System Number (plus org hint fallback)."""
        providers = list(ASN_TO_PROVIDERS.get(asn, [])) if asn else []
        if not providers and asn_org:
            org_lower = asn_org.lower()
            for needle, provider_name in _ASN_ORG_PROVIDER_HINTS:
                if needle in org_lower and provider_name in PROVIDER_REGISTRY:
                    providers.append(provider_name)
                    break
        return providers

    def _query_cymru_asn(self, ip_obj: ipaddress._BaseAddress) -> Tuple[Optional[int], str, str]:
        """Performs fast zero-key Team Cymru DNS TXT lookup for ASN, AS organization, and ISO country code."""
        resolver = dns.resolver.Resolver(configure=True)
        ns_list = getattr(resolver, "nameservers", None)
        if isinstance(ns_list, list) and ns_list:
            # Local/VPN resolvers (e.g. 10.x.x.x) frequently stall TXT lookups; try public resolvers first.
            resolver.nameservers = _prioritize_cymru_nameservers(ns_list)
        timeout = min(float(self.config.request_timeout), 1.5)
        resolver.timeout = timeout
        resolver.lifetime = max(timeout, 2.5)

        qname = _cymru_origin_qname(ip_obj)
        asn: Optional[int] = None
        country_code = ""
        try:
            answers = resolver.resolve(qname, "TXT")
            for rdata in answers:
                txt = _extract_txt_record(rdata)
                parts = [p.strip() for p in txt.split("|")]
                first_field = parts[0] if parts else ""
                if first_field:
                    asn_token = first_field.split()[0]
                    if asn_token.isdigit():
                        asn = int(asn_token)
                        if len(parts) >= 3 and len(parts[2]) == 2 and parts[2].isalpha():
                            country_code = parts[2].upper()
                        break
        except Exception:
            return None, "", ""

        if not asn:
            return None, "", ""

        with self._lock:
            cached_org = self._asn_org_cache.get(asn)
        if cached_org is not None:
            return asn, cached_org, country_code

        asn_org = ""
        try:
            org_answers = resolver.resolve(f"AS{asn}.asn.cymru.com", "TXT")
            for rdata in org_answers:
                txt = _extract_txt_record(rdata)
                parts = [p.strip() for p in txt.split("|")]
                if len(parts) >= 5 and parts[-1]:
                    asn_org = parts[-1]
                    break
        except Exception:
            asn_org = ""

        with self._lock:
            self._asn_org_cache[asn] = asn_org
        return asn, asn_org, country_code

    def _query_rdap_ip(self, clean_ip: str) -> str:
        """Queries public bootstrap RDAP (rdap.org -> RIR) for IP allocation organization metadata."""
        rdap_timeout = min(float(self.config.request_timeout), 2.5)
        for url in (
            f"https://rdap.org/ip/{clean_ip}",
            f"https://rdap.arin.net/registry/ip/{clean_ip}",
        ):
            try:
                resp = self.session.get(
                    url,
                    timeout=rdap_timeout,
                    headers={"Accept": "application/rdap+json, application/json"},
                    allow_redirects=True,
                )
                if resp.status_code == 200:
                    org = _extract_rdap_org(resp.json())
                    if org:
                        return org
            except Exception:
                continue
        return ""

    def lookup_ip_intel(
        self,
        ip_str: str,
        allow_network: Optional[bool] = None,
        allow_rdap: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Enriches an IP with ASN, country code, and RDAP data using thread-safe caching and graceful fallback.
        Uses zero-key Team Cymru DNS-to-ASN TXT resolution when live network lookups are enabled.
        """
        clean_ip = (ip_str or "").strip()
        if not clean_ip:
            return {"asn": None, "asn_org": "", "country_code": "", "rdap_org": "", "asn_providers": [], "status": "unavailable"}

        run_live = self.config.enable_live_updates if allow_network is None else bool(allow_network)
        run_rdap = (self.config.enable_live_updates if allow_rdap is None else (bool(allow_rdap) and run_live))

        with self._lock:
            cached = self._memory_cache.get(clean_ip)
            already_live = clean_ip in self._live_queried
            already_rdap = clean_ip in self._rdap_queried
        if cached is not None:
            asn_satisfied = (not run_live or cached.get("status") == "enriched" or already_live)
            rdap_satisfied = (not run_rdap or bool(cached.get("rdap_org")) or already_rdap)
            if asn_satisfied and rdap_satisfied:
                return dict(cached)

        result: Dict[str, Any] = dict(cached) if cached is not None else {
            "asn": None,
            "asn_org": "",
            "country_code": "",
            "rdap_org": "",
            "asn_providers": [],
            "status": "unavailable",
        }

        if not self.config.enable_asn_enrichment and not self.config.enable_rdap_enrichment:
            with self._lock:
                self._memory_cache[clean_ip] = result
            return dict(result)

        ip_obj = _parse_public_routable_ip(clean_ip) if (run_live or run_rdap) else None

        # 1. Zero-key Team Cymru DNS-to-ASN lookup (~30ms)
        if self.config.enable_asn_enrichment and run_live and ip_obj is not None and not already_live:
            asn, asn_org, country_code = self._query_cymru_asn(ip_obj)
            if asn:
                result["asn"] = asn
                result["asn_org"] = asn_org
                result["country_code"] = country_code
                result["asn_providers"] = self.get_providers_for_asn(asn, asn_org)
                result["status"] = "enriched"

        # 2. Optional online RDAP lookup (triggered via global live updates or explicit allow_rdap=True)
        if self.config.enable_rdap_enrichment and run_rdap and ip_obj is not None and not already_rdap:
            rdap_org = self._query_rdap_ip(clean_ip)
            if rdap_org:
                result["rdap_org"] = rdap_org
                if not result.get("asn_providers"):
                    result["asn_providers"] = self.get_providers_for_asn(result.get("asn"), rdap_org)
                result["status"] = "enriched"

        with self._lock:
            self._memory_cache[clean_ip] = result
            if run_live:
                self._live_queried.add(clean_ip)
            if run_rdap:
                self._rdap_queried.add(clean_ip)
        return dict(result)

    def detect_asn_cidr_conflict(
        self,
        cidr_provider: Optional[str],
        asn_providers: List[str]
    ) -> Tuple[bool, List[Dict[str, Any]]]:
        """
        Checks for discrepancies between CIDR matching and ASN ownership.
        Returns (is_conflict, candidates_list).
        """
        if not cidr_provider and not asn_providers:
            return False, []

        candidates = []
        if cidr_provider:
            candidates.append({
                "provider": cidr_provider,
                "cidr_match": True,
                "asn_match": cidr_provider in asn_providers,
            })

        for p in asn_providers:
            if p != cidr_provider:
                candidates.append({
                    "provider": p,
                    "cidr_match": False,
                    "asn_match": True,
                })

        is_conflict = len(candidates) > 1 and any(not c["asn_match"] or not c["cidr_match"] for c in candidates)
        return is_conflict, candidates


GLOBAL_ASN_RDAP = AsnRdapService()
