"""
ASN and RDAP Intelligence & Enrichment Layer.
Provides network ownership signals without equating ASN ownership to WAF confirmation.
Uses bounded LRU caches with failure TTLs, word-boundary org hints, and shared-ASN awareness.
"""
from collections import OrderedDict
import ipaddress
import logging
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import dns.resolver
import requests

from enumerator.intelligence.config import GLOBAL_CONFIG, IntelligenceConfig
from enumerator.intelligence.registry import PROVIDER_REGISTRY, get_provider

logger = logging.getLogger("subzero.intel.asn")

_NON_ROUTABLE_SPECIAL_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("2001:db8::/32"),
)

_MAX_CACHE_ENTRIES = 4096
_NEGATIVE_TTL_SECONDS = 300.0
_POSITIVE_TTL_SECONDS = 3600.0

_ASN_ORG_PROVIDER_HINTS: Tuple[Tuple[re.Pattern, str], ...] = tuple(
    (re.compile(pat, re.I), name)
    for pat, name in (
        (r"\bcloudflarenet\b|\bcloudflare\b", "Cloudflare WAF"),
        (r"\bakamai\b", "Akamai App & API Protector"),
        (r"\bincapsula\b|\bimperva\b", "Imperva WAF"),
        (r"\bfastly\b", "Fastly CDN"),
        (r"\bsucuri\b", "Sucuri WAF"),
        (r"\bddos-guard\b", "DDoS-Guard"),
        (r"\bedgecast\b", "Edgio WAF"),
        (r"\bstackpath\b|\bhighwinds\b", "StackPath WAF"),
        (r"\bgcore\b", "Gcore CDN / WAF"),
        (r"\bqrator\b", "Qrator WAF / DDoS"),
        (r"\bstormwall\b", "StormWall WAF / DDoS"),
        (r"\bcdn77\b|\bdatacamp\s+(?:ltd|limited|s\.?r\.?o\.?)\b", "CDN77"),
        (r"\bcachefly\b", "CacheFly CDN"),
        (r"\byotta\b", "Yotta Cloud (India)"),
        (r"\bctrls\b|\bcloud4c\b", "CtrlS / Cloud4C (India)"),
        (r"\be2e\s+networks\b", "E2E Networks Cloud (India)"),
        (r"\besds\b", "ESDS eNlight Cloud (India)"),
        (r"\bsify\b", "Sify Cloud / Technologies (India)"),
        (r"\bnational\s+informatics\b", "NIC MeghRaj / Govt Cloud (India)"),
        (r"\bsoftlayer\b", "IBM Cloud / SoftLayer"),
        (r"\bionos\b", "IONOS (1&1)"),
        (r"\bleaseweb\b", "Leaseweb"),
        (r"\bhostinger\b", "Hostinger"),
        (r"\bupcloud\b", "UpCloud"),
        (r"\bfly\.io\b", "Fly.io Edge"),
        (r"\brackspace\b", "Rackspace Cloud"),
    )
)


def _extract_rdap_org(data: Any) -> str:
    """Extracts registrant organization (preferring vCard 'org' over 'fn') and netname from RDAP JSON."""
    if not isinstance(data, dict):
        return ""
    net_name = str(data.get("name") or "").strip()
    handle = str(data.get("handle") or "").strip()

    pref_org: List[str] = []
    pref_fn: List[str] = []
    other_org: List[str] = []
    other_fn: List[str] = []

    def _walk_entities(entities: Any, depth: int = 0) -> None:
        if depth > 4 or not isinstance(entities, list):
            return
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            roles = {str(r).lower() for r in (ent.get("roles") or [])}
            is_pref = bool(roles & {"registrant", "administrative", "owner"})
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for prop in vcard[1]:
                    if not (isinstance(prop, list) and len(prop) >= 4):
                        continue
                    pname = str(prop[0]).lower()
                    if pname not in ("org", "fn"):
                        continue
                    val = prop[3]
                    if isinstance(val, list):
                        val = " ".join(str(x) for x in val if x)
                    text = str(val or "").strip()
                    if text and "@" not in text:
                        if is_pref:
                            bucket = pref_org if pname == "org" else pref_fn
                        else:
                            bucket = other_org if pname == "org" else other_fn
                        if text not in bucket:
                            bucket.append(text)
            _walk_entities(ent.get("entities"), depth + 1)

    _walk_entities(data.get("entities"))
    org_name = (pref_org or pref_fn or other_org or other_fn or [""])[0]
    if org_name and net_name and net_name.lower() not in org_name.lower():
        return f"{org_name} ({net_name})"
    return org_name or net_name or handle


def _build_asn_provider_map() -> Dict[int, List[str]]:
    mapping: Dict[int, List[str]] = {}
    for name, meta in PROVIDER_REGISTRY.items():
        for asn in meta.asns:
            mapping.setdefault(asn, []).append(name)
    return mapping


ASN_TO_PROVIDERS: Dict[int, List[str]] = _build_asn_provider_map()


def _parse_public_routable_ip(ip_str: str) -> Optional[ipaddress._BaseAddress]:
    """Parses IP and returns object only if it is globally routable (skips private/RFC5737 test nets)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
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
    if len(cc) != 2 or not cc.isascii() or not cc.isalpha() or cc in ("ZZ", "XX", "T1"):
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
        self._injected_session = session
        self._thread_local = threading.local()
        self._lock = threading.Lock()
        self._memory_cache: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._live_queried: Dict[str, float] = {}
        self._rdap_queried: Dict[str, float] = {}
        self._asn_org_cache: "OrderedDict[int, Tuple[float, str]]" = OrderedDict()
        self._rdap_backoff_until: float = 0.0
        self._cymru_resolver: Optional[dns.resolver.Resolver] = None

    def _get_session(self) -> requests.Session:
        if self._injected_session is not None:
            return self._injected_session
        sess = getattr(self._thread_local, "session", None)
        if sess is None:
            sess = requests.Session()
            self._thread_local.session = sess
        return sess

    def invalidate_cache(self) -> None:
        """Clears ASN/RDAP memory and failure caches."""
        with self._lock:
            self._memory_cache.clear()
            self._live_queried.clear()
            self._rdap_queried.clear()
            self._asn_org_cache.clear()
            self._rdap_backoff_until = 0.0
            self._cymru_resolver = None

    def _get_resolver(self) -> dns.resolver.Resolver:
        resolver = dns.resolver.Resolver(configure=True)
        ns_list = getattr(resolver, "nameservers", None)
        if isinstance(ns_list, list) and ns_list:
            resolver.nameservers = _prioritize_cymru_nameservers(ns_list)
        timeout = min(float(self.config.request_timeout), 1.5)
        resolver.timeout = timeout
        resolver.lifetime = max(timeout, 2.5)
        return resolver

    def get_providers_for_asn(self, asn: Optional[int], asn_org: str = "") -> List[str]:
        """Returns verified providers associated with an Autonomous System Number (plus word-boundary org hint fallback)."""
        providers = list(ASN_TO_PROVIDERS.get(asn, [])) if asn else []
        if not providers and asn_org:
            for pattern, provider_name in _ASN_ORG_PROVIDER_HINTS:
                if pattern.search(asn_org) and provider_name in PROVIDER_REGISTRY:
                    providers.append(provider_name)
                    break
        return providers

    def _query_cymru_asn(self, ip_obj: ipaddress._BaseAddress) -> Tuple[Optional[int], str, str]:
        """Performs fast zero-key Team Cymru DNS TXT lookup for ASN, AS organization, and ISO country code."""
        with self._lock:
            if self._cymru_resolver is None:
                self._cymru_resolver = self._get_resolver()
            resolver = self._cymru_resolver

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

        now = time.monotonic()
        with self._lock:
            org_entry = self._asn_org_cache.get(asn)
            if org_entry and now < org_entry[0]:
                self._asn_org_cache.move_to_end(asn)
                return asn, org_entry[1], country_code

        asn_org = ""
        lookup_ok = False
        try:
            org_answers = resolver.resolve(f"AS{asn}.asn.cymru.com", "TXT")
            for rdata in org_answers:
                txt = _extract_txt_record(rdata)
                parts = [p.strip() for p in txt.split("|")]
                if len(parts) >= 5 and parts[-1]:
                    asn_org = parts[-1]
                    lookup_ok = True
                    break
        except Exception:
            lookup_ok = False

        # Never permanently cache empty asn_org on transient lookup failures
        if lookup_ok and asn_org:
            with self._lock:
                self._asn_org_cache[asn] = (now + _POSITIVE_TTL_SECONDS, asn_org)
                self._asn_org_cache.move_to_end(asn)
                while len(self._asn_org_cache) > _MAX_CACHE_ENTRIES:
                    self._asn_org_cache.popitem(last=False)
        return asn, asn_org, country_code

    def _query_rdap_ip(self, clean_ip: str) -> str:
        """Queries public bootstrap RDAP with 429 cooldown backoff."""
        now = time.monotonic()
        with self._lock:
            if now < self._rdap_backoff_until:
                return ""
        rdap_timeout = min(float(self.config.request_timeout), 2.5)
        sess = self._get_session()
        for url in (
            f"https://rdap.org/ip/{clean_ip}",
            f"https://rdap.arin.net/registry/ip/{clean_ip}",
        ):
            try:
                resp = sess.get(
                    url,
                    timeout=rdap_timeout,
                    headers={"Accept": "application/rdap+json, application/json"},
                    allow_redirects=True,
                )
                if resp.status_code == 429:
                    with self._lock:
                        self._rdap_backoff_until = time.monotonic() + 30.0
                    return ""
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
        Enriches an IP with ASN, country code, and RDAP data using bounded LRU caches
        with separate positive/negative TTLs and graceful fallback.
        """
        clean_ip = (ip_str or "").strip()
        if not clean_ip:
            return {"asn": None, "asn_org": "", "country_code": "", "rdap_org": "", "asn_providers": [], "status": "unavailable"}

        run_live = self.config.enable_live_updates if allow_network is None else bool(allow_network)
        # Allow explicit allow_rdap=True even when allow_network=False
        run_rdap = self.config.enable_live_updates if allow_rdap is None else bool(allow_rdap)
        now = time.monotonic()

        with self._lock:
            cached = self._memory_cache.get(clean_ip)
            live_exp = self._live_queried.get(clean_ip, 0.0)
            rdap_exp = self._rdap_queried.get(clean_ip, 0.0)
            already_live = now < live_exp
            already_rdap = now < rdap_exp
            if cached is not None:
                self._memory_cache.move_to_end(clean_ip)

        if cached is not None:
            asn_satisfied = (not run_live or (cached.get("status") == "enriched" and cached.get("asn")) or already_live)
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

        asn_ok = False
        if self.config.enable_asn_enrichment and run_live and ip_obj is not None and not already_live:
            asn, asn_org, country_code = self._query_cymru_asn(ip_obj)
            if asn:
                asn_ok = True
                result["asn"] = asn
                result["asn_org"] = asn_org
                result["country_code"] = country_code
                result["asn_providers"] = self.get_providers_for_asn(asn, asn_org)
                result["status"] = "enriched"

        rdap_ok = False
        if self.config.enable_rdap_enrichment and run_rdap and ip_obj is not None and not already_rdap:
            rdap_org = self._query_rdap_ip(clean_ip)
            if rdap_org:
                rdap_ok = True
                result["rdap_org"] = rdap_org
                if not result.get("asn_providers"):
                    result["asn_providers"] = self.get_providers_for_asn(result.get("asn"), rdap_org)
                result["status"] = "enriched"

        with self._lock:
            self._memory_cache[clean_ip] = result
            self._memory_cache.move_to_end(clean_ip)
            while len(self._memory_cache) > _MAX_CACHE_ENTRIES:
                self._memory_cache.popitem(last=False)
            if run_live:
                ttl = _POSITIVE_TTL_SECONDS if asn_ok else _NEGATIVE_TTL_SECONDS
                self._live_queried[clean_ip] = now + ttl
            if run_rdap:
                ttl = _POSITIVE_TTL_SECONDS if rdap_ok else _NEGATIVE_TTL_SECONDS
                self._rdap_queried[clean_ip] = now + ttl
            if len(self._live_queried) > _MAX_CACHE_ENTRIES:
                self._live_queried = {k: v for k, v in self._live_queried.items() if v > now}
            if len(self._rdap_queried) > _MAX_CACHE_ENTRIES:
                self._rdap_queried = {k: v for k, v in self._rdap_queried.items() if v > now}
        return dict(result)

    def detect_asn_cidr_conflict(
        self,
        cidr_provider: Optional[str],
        asn_providers: List[str],
    ) -> Tuple[bool, List[Dict[str, Any]]]:
        """
        Checks for genuine cross-vendor discrepancies between CIDR matching and ASN ownership.
        Providers sharing an ASN (e.g. AWS WAF & AWS EC2 on AS16509, Azure WAF & Azure on AS8075,
        Google Cloud Armor & GCP on AS15169) are NOT treated as conflicting.
        """
        if not cidr_provider and not asn_providers:
            return False, []

        cidr_meta = get_provider(cidr_provider) if cidr_provider else None
        cidr_asns = set(cidr_meta.asns) if cidr_meta else set()

        def _same_vendor_or_shared_asn(other_name: str) -> bool:
            if not cidr_provider:
                return False
            if other_name == cidr_provider:
                return True
            other_meta = get_provider(other_name)
            if other_meta and cidr_asns and (cidr_asns & set(other_meta.asns)):
                return True
            return False

        candidates = []
        if cidr_provider:
            candidates.append({
                "provider": cidr_provider,
                "cidr_match": True,
                "asn_match": any(_same_vendor_or_shared_asn(p) for p in asn_providers),
            })

        unrelated_asn_providers = []
        for p in asn_providers:
            if not _same_vendor_or_shared_asn(p):
                unrelated_asn_providers.append(p)
                candidates.append({
                    "provider": p,
                    "cidr_match": False,
                    "asn_match": True,
                })

        is_conflict = bool(cidr_provider and unrelated_asn_providers)
        return is_conflict, candidates


GLOBAL_ASN_RDAP = AsnRdapService()
