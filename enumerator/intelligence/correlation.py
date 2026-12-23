"""
Evidence-Based Correlation Engine for SubZero.
Combines CIDR network matching, ASN ownership, CNAME signatures, and HTTP fingerprints.
Enforces evidence hierarchy: HTTP > CNAME > CIDR > ASN > RDAP.
Distinguishes Network Provider / CDN hints from WAF Confirmation, and Unknown from Direct Origin.
"""
import logging
from typing import Any, Dict, List, Optional

from enumerator.intelligence.asn_rdap import GLOBAL_ASN_RDAP, AsnRdapService, country_info_from_code
from enumerator.intelligence.database import GLOBAL_DATABASE, IntelligenceDatabase
from enumerator.intelligence.models import (
    EvidenceBundle,
    SingleIPClassification,
)
from enumerator.intelligence.registry import PROVIDER_REGISTRY, get_provider

logger = logging.getLogger("subzero.intel.correlation")


class CorrelationEngine:
    """
    Correlates multiple signals to arrive at an evidence-backed classification.
    """

    def __init__(
        self,
        db: Optional[IntelligenceDatabase] = None,
        asn_service: Optional[AsnRdapService] = None,
    ):
        self.db = db or GLOBAL_DATABASE
        self.asn_service = asn_service or GLOBAL_ASN_RDAP

    def classify_single_ip(
        self,
        ip_str: str,
        cname_str: str = "",
        http_waf_info: Optional[Dict[str, Any]] = None,
        asn_override: Optional[int] = None,
        live_asn: Optional[bool] = None,
        live_rdap: Optional[bool] = None,
    ) -> SingleIPClassification:
        """
        Classifies an individual IP address with full evidence correlation.
        """
        clean_ip = (ip_str or "").strip()
        if not clean_ip:
            return SingleIPClassification(
                ip="",
                network_provider="Unknown",
                service_provider="Unknown",
                waf_provider="Unknown",
                waf_confirmed=False,
                is_cdn=False,
                is_origin=False,
                badge_type="none",
                label="No IP",
                confidence="none",
                evidence=EvidenceBundle(),
                status="unknown",
            )

        evidence = EvidenceBundle()

        # 1. CIDR Network Lookup (true cross-category LPM)
        cidr_match = self.db.lookup_ip(clean_ip)
        cidr_provider = None
        is_cdn_cidr = False
        is_origin_cidr = False
        badge_type = "unknown"
        label = "Unknown / Unclassified"

        if cidr_match:
            cidr_provider, is_cdn_cidr, is_origin_cidr, badge_type, label, prov_data = cidr_match
            evidence.cidr_match = True
            evidence.details["cidr_provider"] = cidr_provider
            evidence.details["provenance"] = prov_data

        # 2. ASN, Country & RDAP Enrichment
        asn_info = self.asn_service.lookup_ip_intel(
            clean_ip, allow_network=live_asn, allow_rdap=live_rdap
        )
        effective_asn = asn_override or asn_info.get("asn")
        asn_org = asn_info.get("asn_org", "")
        rdap_org = asn_info.get("rdap_org", "")
        asn_country = asn_info.get("country_code", "")
        asn_providers = self.asn_service.get_providers_for_asn(effective_asn, asn_org=asn_org) if effective_asn else []
        if not asn_providers and rdap_org:
            asn_providers = list(asn_info.get("asn_providers") or self.asn_service.get_providers_for_asn(effective_asn, asn_org=rdap_org))
        if effective_asn:
            evidence.asn_match = bool(asn_providers)
            evidence.details["asn"] = effective_asn
            if asn_org:
                evidence.details["asn_org"] = asn_org
            if asn_country:
                evidence.details["country_code"] = asn_country
            evidence.details["asn_providers"] = asn_providers
        if rdap_org:
            evidence.rdap_match = True
            evidence.details["rdap_org"] = rdap_org

        # 3. CNAME Fingerprinting
        cname_match = self.classify_cname_strict(cname_str) if cname_str else None
        if cname_match:
            evidence.cname_match = True
            evidence.details["cname_provider"] = cname_match.get("waf_provider")

        # 4. HTTP Evidence (ignore origin-CA TLS hints as edge WAF protection)
        effective_http = None
        if http_waf_info and http_waf_info.get("waf_provider"):
            if http_waf_info.get("is_origin_ca"):
                evidence.details["origin_ca_detected"] = http_waf_info.get("evidence", "Origin CA certificate")
            else:
                effective_http = http_waf_info
                evidence.http_headers_match = True
                evidence.http_body_match = bool(http_waf_info.get("is_blocked"))
                evidence.details["http_provider"] = http_waf_info.get("waf_provider")
                evidence.details["http_evidence"] = http_waf_info.get("evidence", "")
                if http_waf_info.get("layers"):
                    evidence.details["waf_layers"] = http_waf_info.get("layers")

        # ---------------------------------------------------------------------
        # Correlation & Evidence Hierarchy Resolution
        # ---------------------------------------------------------------------
        network_provider = cidr_provider or (asn_providers[0] if asn_providers else "Unknown")
        service_provider = "Unknown"
        waf_provider = "None"
        waf_confirmed = False
        is_cdn = False
        is_origin = False
        confidence = "none"
        status = "classified"

        # Signal 1: HTTP-Level Evidence
        if effective_http:
            http_p = effective_http["waf_provider"]
            service_provider = http_p
            waf_provider = http_p
            is_passive_hint = bool(effective_http.get("is_passive_hint") or effective_http.get("is_cdn_only"))
            is_tls_only = bool(effective_http.get("detected_via") == "tls_cert")
            waf_confirmed = not is_passive_hint and not is_tls_only
            is_cdn = True
            is_origin = False
            badge_type = effective_http.get("badge_type") or "waf"
            label = http_p
            confidence = "high" if waf_confirmed else "medium"

        # Signal 2: CNAME-Level Evidence
        elif cname_match:
            cname_p = cname_match["waf_provider"]
            service_provider = cname_p
            waf_provider = cname_p
            is_cdn = cname_match["is_cdn"]
            is_origin = cname_match["is_origin"]
            badge_type = cname_match["badge_type"]
            label = f"{cname_p} (CNAME)"

            # Exact provider equality prevents "Microsoft Azure" colliding with "Microsoft Azure WAF"
            if cidr_provider and cidr_provider.lower() == cname_p.lower():
                waf_confirmed = is_cdn
                confidence = "high"
            elif cidr_provider and cidr_provider.lower() != cname_p.lower():
                # CNAME disagrees with CIDR: do not confirm WAF without live HTTP proof
                waf_confirmed = False
                confidence = "medium"
                status = "conflicting"
                evidence.details["conflict_candidates"] = [
                    {"provider": cidr_provider, "cidr_match": True, "cname_match": False},
                    {"provider": cname_p, "cidr_match": False, "cname_match": True},
                ]
            else:
                waf_confirmed = is_cdn
                confidence = "medium"

        # Signal 3: CIDR Network Match
        elif cidr_match:
            service_provider = cidr_provider
            badge_type = cidr_match[3]
            label = cidr_match[4]
            is_cdn = is_cdn_cidr
            is_origin = is_origin_cidr

            if is_cdn:
                waf_provider = cidr_provider
                # CIDR match alone indicates provider network detected, NOT active WAF enforcement
                waf_confirmed = False
                confidence = "medium"
            elif is_origin:
                waf_provider = cidr_provider
                waf_confirmed = False
                confidence = "high"
            else:
                # Consumer/enterprise ISP telecom allocation (not guaranteed direct-origin hosting)
                waf_provider = cidr_provider
                waf_confirmed = False
                confidence = "low"

        # Signal 4: ASN-Only Evidence
        elif asn_providers:
            asn_p = asn_providers[0]
            network_provider = asn_p
            meta = get_provider(asn_p)
            if meta:
                is_cdn = meta.is_cdn
                is_origin = meta.is_origin
                badge_type = meta.badge_type
                label = f"{asn_p} (ASN)"
                waf_provider = asn_p
            confidence = "low"

        # Signal 5: Unrecognized -> Unknown MUST NOT equal Direct Origin
        else:
            network_provider = "Unknown"
            service_provider = "Unknown"
            waf_provider = "Unknown"
            waf_confirmed = False
            is_cdn = False
            is_origin = False
            badge_type = "unknown"
            label = "Unknown / Unclassified"
            confidence = "none"
            status = "unknown"

        # Genuine cross-vendor ASN vs CIDR discrepancy (ignores shared-ASN same-vendor pairs)
        is_conflict, conflict_candidates = self.asn_service.detect_asn_cidr_conflict(cidr_provider, asn_providers)
        if is_conflict:
            status = "conflicting"
            evidence.details["conflict_candidates"] = conflict_candidates

        c_name, c_code, c_flag = ("Global", "", "🌐")
        if asn_country:
            c_name, c_code, c_flag = country_info_from_code(asn_country)

        return SingleIPClassification(
            ip=clean_ip,
            network_provider=network_provider,
            service_provider=service_provider,
            waf_provider=waf_provider,
            waf_confirmed=waf_confirmed,
            is_cdn=is_cdn,
            is_origin=is_origin,
            badge_type=badge_type,
            label=label,
            confidence=confidence,
            evidence=evidence,
            country_name=c_name,
            country_code=c_code,
            country_flag=c_flag,
            status=status,
            asn=effective_asn,
            asn_org=asn_org,
            rdap_org=rdap_org,
        )

    def classify_cname_strict(self, cname_str: str) -> Optional[Dict[str, Any]]:
        """
        Strict DNS label & suffix CNAME matcher. Avoids broad substring false positives.
        """
        cname_clean = (cname_str or "").strip().lower().rstrip(".")
        if not cname_clean:
            return None

        for name, meta in PROVIDER_REGISTRY.items():
            for pattern in meta.cname_signatures:
                pat_clean = pattern.strip().lower().rstrip(".")
                if cname_clean == pat_clean or cname_clean.endswith(f".{pat_clean}"):
                    return {
                        "is_cdn": meta.is_cdn,
                        "waf_provider": meta.name,
                        "is_origin": meta.is_origin,
                        "badge_type": meta.badge_type,
                        "label": meta.name,
                        "detected_via": "cname",
                        "cname": cname_clean,
                    }
        return None

    def classify_ips_multi(
        self,
        ip_list: List[str],
        cname_str: str = "",
        http_waf_info: Optional[Dict[str, Any]] = None,
        get_geo_func=None,
        live_asn: Optional[bool] = None,
        live_rdap: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Classifies every unique resolved IP independently, avoids broadcasting single-IP
        HTTP hints across unrelated secondary IPs, and reports mixed CDN+Origin exposure clearly.
        """
        valid_ips = list(dict.fromkeys(ip.strip() for ip in (ip_list or []) if isinstance(ip, str) and ip.strip()))

        if not valid_ips:
            cname_res = self.classify_cname_strict(cname_str) if cname_str else None
            if cname_res:
                return {
                    "primary_ip": "",
                    "all_ips": [],
                    "all_ip_classifications": [],
                    "is_cdn": cname_res["is_cdn"],
                    "waf_provider": cname_res["waf_provider"],
                    "is_origin": cname_res["is_origin"],
                    "badge_type": cname_res["badge_type"],
                    "label": f"{cname_res['waf_provider']} (CNAME)",
                    "cname": cname_str.strip(),
                    "mixed_cdn_and_origin": False,
                    "summary": {
                        "providers": [cname_res["waf_provider"]],
                        "has_cdn": cname_res["is_cdn"],
                        "has_origin_candidate": cname_res["is_origin"],
                        "total_ips": 0,
                    },
                }
            return {
                "primary_ip": "",
                "all_ips": [],
                "all_ip_classifications": [],
                "is_cdn": False,
                "waf_provider": "None",
                "is_origin": False,
                "badge_type": "none",
                "label": "No IP",
                "mixed_cdn_and_origin": False,
                "summary": {
                    "providers": [],
                    "has_cdn": False,
                    "has_origin_candidate": False,
                    "total_ips": 0,
                },
            }

        classifications: List[SingleIPClassification] = []
        for idx, ip in enumerate(valid_ips):
            # Only apply host-level http_waf_info to the probed primary IP (index 0)
            per_ip_http = http_waf_info if idx == 0 else None
            cls = self.classify_single_ip(
                ip,
                cname_str=cname_str,
                http_waf_info=per_ip_http,
                live_asn=live_asn,
                live_rdap=live_rdap,
            )
            if get_geo_func:
                geo = get_geo_func(ip)
                if not (geo.get("country_name") in ("Global", "Unknown") and cls.country_code):
                    cls.country_name = geo.get("country_name", "Global")
                    cls.country_code = geo.get("country_code", "")
                    cls.country_flag = geo.get("country_flag", "🌐")
            classifications.append(cls)

        primary_cls = classifications[0]
        detected_providers = list(
            dict.fromkeys(c.waf_provider for c in classifications if c.waf_provider not in ("None", "Unknown"))
        )
        has_cdn = any(c.is_cdn for c in classifications)
        has_origin = any(c.is_origin for c in classifications)
        mixed = has_cdn and has_origin

        result: Dict[str, Any] = {
            "primary_ip": primary_cls.ip,
            "all_ips": valid_ips,
            "all_ip_classifications": [c.to_dict() for c in classifications],
            "is_cdn": has_cdn,
            "is_origin": primary_cls.is_origin,
            "waf_provider": primary_cls.waf_provider,
            "badge_type": primary_cls.badge_type,
            "label": (f"{primary_cls.label} [Mixed CDN+Origin]" if mixed else primary_cls.label),
            "mixed_cdn_and_origin": mixed,
            "country_name": primary_cls.country_name,
            "country_code": primary_cls.country_code,
            "country_flag": primary_cls.country_flag,
            "confidence": primary_cls.confidence,
            "waf_confirmed": primary_cls.waf_confirmed,
            "summary": {
                "providers": detected_providers,
                "has_cdn": has_cdn,
                "has_origin_candidate": has_origin,
                "mixed_cdn_and_origin": mixed,
                "total_ips": len(valid_ips),
            },
        }

        cname_match = self.classify_cname_strict(cname_str) if cname_str else None
        if cname_match and not result["is_cdn"]:
            result["is_cdn"] = True
            result["waf_provider"] = cname_match["waf_provider"]
            result["is_origin"] = False
            result["badge_type"] = cname_match["badge_type"]
            result["label"] = f"{cname_match['waf_provider']} (CNAME)"
            result["cname"] = cname_str.strip()
            result["summary"]["has_cdn"] = True
            if cname_match["waf_provider"] not in result["summary"]["providers"]:
                result["summary"]["providers"].append(cname_match["waf_provider"])

        return result


GLOBAL_CORRELATION_ENGINE = CorrelationEngine()
