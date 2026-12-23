"""
Dynamic Intelligence Updater & Feed Adapters.
Refreshes provider network ranges using official machine-readable feeds with TLS verification.
Maintains ETag, versioning, change detection, atomic batched persistence, and LKG fallback.
"""
import datetime
import ipaddress
import logging
import re
from typing import Any, Dict, List, Optional, Tuple

import requests

from enumerator.intelligence.config import GLOBAL_CONFIG, IntelligenceConfig
from enumerator.intelligence.database import GLOBAL_DATABASE, IntelligenceDatabase
from enumerator.intelligence.models import (
    DynamicSourceType,
    ProviderDataset,
    RangeProvenance,
)
from enumerator.intelligence.registry import PROVIDER_REGISTRY, get_provider
from enumerator.intelligence.validation import (
    sanitize_and_deduplicate_cidrs,
    validate_dataset_change,
)

logger = logging.getLogger("subzero.intel.updater")

_AZURE_SERVICETAG_LINK_RE = re.compile(
    r"https://download\.microsoft\.com/download/[^\"'\s<>]+?ServiceTags_Public_\d+\.json",
    re.IGNORECASE,
)


def _parse_iso_utc(raw: str) -> Optional[datetime.datetime]:
    """Parses ISO-8601 timestamp safely, normalizing naive timestamps to UTC."""
    if not raw:
        return None
    try:
        dt = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except (ValueError, TypeError):
        return None


class IntelligenceUpdater:
    """
    Manages downloading, validating, and updating provider network intelligence.
    Always verifies TLS certificates for authoritative intelligence feeds.
    """

    def __init__(
        self,
        db: Optional[IntelligenceDatabase] = None,
        config: Optional[IntelligenceConfig] = None,
        session: Optional[requests.Session] = None,
    ):
        self.db = db or GLOBAL_DATABASE
        self.config = config or GLOBAL_CONFIG
        self.session = session or requests.Session()
        if self.config.proxy_url:
            self.session.proxies = {
                "http": self.config.proxy_url,
                "https": self.config.proxy_url,
            }

    def _mark_existing_status(
        self,
        existing_dataset: Optional[ProviderDataset],
        status: str,
        *,
        last_checked: Optional[str] = None,
        last_diff: Optional[Dict[str, Any]] = None,
    ) -> None:
        if not existing_dataset:
            return
        with self.db._lock:
            existing_dataset.status = status
            if last_checked:
                existing_dataset.last_checked = last_checked
            if last_diff is not None:
                existing_dataset.last_diff = last_diff

    def _commit_dataset(
        self,
        provider_name: str,
        meta,
        existing_dataset: Optional[ProviderDataset],
        url: str,
        raw_cidrs: List[str],
        new_version: Optional[str],
        etag: Optional[str],
        resp_source: str = "official",
        *,
        status_override: str = "healthy",
        defer_save: bool = False,
    ) -> Dict[str, Any]:
        """Validates, diffs, persists, and indexes refreshed CIDR lists for a provider."""
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if not raw_cidrs:
            msg = f"Downloaded content for {provider_name} contained no CIDRs. Provider dataset rejected."
            logger.warning("[INTEL] %s", msg)
            self._mark_existing_status(
                existing_dataset,
                "stale",
                last_checked=now_iso,
                last_diff={"checked_at": now_iso, "status": "rejected", "reason": msg},
            )
            if not defer_save:
                self.db.save_to_cache()
            return {"status": "rejected", "provider": provider_name, "error": "empty_or_invalid_feed", "message": msg}

        valid_cidrs, rejected = sanitize_and_deduplicate_cidrs(raw_cidrs)
        if rejected:
            logger.debug("[INTEL] %s: rejected %d invalid/non-global CIDRs: %s", provider_name, len(rejected), rejected[:3])

        prev_all = (existing_dataset.ipv4 + existing_dataset.ipv6) if existing_dataset else []
        # One-time baseline migration only applies when leaving bundled baseline seeds
        is_baseline = bool(
            existing_dataset
            and existing_dataset.source in ("baseline", "last_known_good_baseline")
        )
        is_valid, reason = validate_dataset_change(
            provider_name,
            valid_cidrs,
            prev_all,
            is_baseline_migration=is_baseline,
        )

        if not is_valid:
            msg = f"Dataset change rejected for {provider_name}: {reason}"
            logger.warning("[INTEL] Provider dataset rejected. %s", msg)
            self._mark_existing_status(
                existing_dataset,
                "stale",
                last_checked=now_iso,
                last_diff={"checked_at": now_iso, "status": "rejected", "reason": reason},
            )
            if not defer_save:
                self.db.save_to_cache()
            return {"status": "rejected", "provider": provider_name, "reason": reason, "message": msg}

        new_v4 = []
        new_v6 = []
        for c in valid_cidrs:
            try:
                net = ipaddress.ip_network(c, strict=False)
                if net.version == 4:
                    new_v4.append(c)
                else:
                    new_v6.append(c)
            except Exception:
                continue

        prev_set = set(prev_all)
        new_set = set(valid_cidrs)
        added = sorted(new_set - prev_set)
        removed = sorted(prev_set - new_set)

        provenance = [
            RangeProvenance(
                cidr=c,
                provider=provider_name,
                source=meta.strategy.value,
                source_url=url,
                retrieved_at=now_iso,
                feed_version=new_version or etag or "1.0",
            ).to_dict()
            for c in valid_cidrs
        ]

        last_diff = {
            "checked_at": now_iso,
            "status": "changed" if (added or removed) else "unchanged",
            "added_count": len(added),
            "removed_count": len(removed),
            "added": added[:50],
            "removed": removed[:50],
        }

        updated_dataset = ProviderDataset(
            provider=provider_name,
            category=meta.category.value,
            ipv4=new_v4,
            ipv6=new_v6,
            asns=meta.asns,
            source=resp_source,
            source_url=url,
            last_checked=now_iso,
            last_changed=now_iso if (added or removed or not existing_dataset) else existing_dataset.last_changed,
            etag=etag,
            version=new_version or (existing_dataset.version if existing_dataset else "1.0"),
            status=status_override,
            provenance=provenance,
            last_diff=last_diff,
        )

        self.db.update_provider_dataset(updated_dataset)
        self.db.invalidate_cache()
        if not defer_save:
            self.db.save_to_cache()

        if added or removed:
            logger.info("[INTEL] %s updated: +%d / -%d CIDRs.", provider_name, len(added), len(removed))
        else:
            logger.info("[INTEL] %s unchanged.", provider_name)

        return {
            "status": "updated",
            "provider": provider_name,
            "total_cidrs": len(valid_cidrs),
            "ipv4_count": len(new_v4),
            "ipv6_count": len(new_v6),
            "added_count": len(added),
            "removed_count": len(removed),
            "added": added[:15],
            "removed": removed[:15],
            "etag": etag,
        }

    def _fetch_ripestat_bgp_prefixes(
        self, provider_name: str, meta, headers: Dict[str, str]
    ) -> Tuple[Optional[List[str]], str, Optional[str], Optional[str], bool]:
        """
        Fetches announced BGP prefixes from RIPEstat zero-key API for dedicated-ASN providers.
        Returns (prefixes, url, version, err_msg, all_asns_succeeded).
        """
        all_prefixes: List[str] = []
        filtered_prefixes: List[str] = []
        primary_url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{meta.asns[0]}"
        succeeded = 0
        failed_asns: List[int] = []
        last_err = ""

        for asn in meta.asns:
            asn_url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
            try:
                resp = self.session.get(
                    asn_url,
                    headers=headers,
                    timeout=self.config.request_timeout,
                    verify=True,
                )
            except Exception as exc:
                last_err = str(exc)
                failed_asns.append(asn)
                continue

            if resp.status_code != 200:
                last_err = f"HTTP {resp.status_code}"
                failed_asns.append(asn)
                continue

            try:
                data = resp.json()
            except Exception as exc:
                last_err = f"JSON parse error: {exc}"
                failed_asns.append(asn)
                continue

            succeeded += 1
            entries = (data.get("data") or {}).get("prefixes") or []
            for item in entries:
                if not isinstance(item, dict):
                    continue
                prefix = item.get("prefix")
                if not isinstance(prefix, str) or not prefix.strip():
                    continue
                prefix_s = prefix.strip()
                all_prefixes.append(prefix_s)
                try:
                    net = ipaddress.ip_network(prefix_s, strict=False)
                    if (net.version == 4 and net.prefixlen <= 28) or (net.version == 6 and net.prefixlen <= 64):
                        filtered_prefixes.append(prefix_s)
                except Exception:
                    continue

        if succeeded == 0:
            return None, primary_url, None, last_err or "RIPEstat request failed", False

        all_ok = (len(failed_asns) == 0)
        if not all_ok:
            last_err = f"Partial ASN failure (failed: {failed_asns}; {last_err})"
        chosen = filtered_prefixes if filtered_prefixes else all_prefixes
        version = datetime.datetime.now(datetime.timezone.utc).strftime("bgp-%Y%m%d")
        return chosen, primary_url, version, (None if all_ok else last_err), all_ok

    def _fetch_bunnycdn_ipv6(self, headers: Dict[str, str], timeout: float) -> List[str]:
        """Fetches BunnyCDN IPv6 edge server list when available."""
        try:
            resp = self.session.get(
                "https://bunnycdn.com/api/system/edgeserverlist/IPv6",
                headers=headers,
                timeout=timeout,
                verify=True,
            )
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, list):
                    return [str(x) for x in data if isinstance(x, str)]
                return [ln.strip() for ln in resp.text.splitlines() if ln.strip() and not ln.startswith("#")]
        except Exception as exc:
            logger.debug("[INTEL] BunnyCDN IPv6 fetch skipped: %s", exc)
        return []

    def update_provider(self, provider_name: str, force: bool = False, *, _defer_save: bool = False) -> Dict[str, Any]:
        """
        Refreshes a specific provider's ranges from its authoritative HTTP feed or RIPEstat BGP ASNs.
        Returns a summary dictionary of the update result including +added / -removed diffs.
        """
        meta = get_provider(provider_name)
        if not meta:
            return {"status": "error", "message": f"Provider '{provider_name}' not found in registry."}

        existing_dataset = self.db.providers.get(provider_name)
        url = meta.source_url
        use_bgp_sync = (
            not url
            and getattr(meta, "supports_bgp_sync", False)
            and bool(meta.asns)
            and meta.strategy in (DynamicSourceType.ASN_BGP, DynamicSourceType.VENDOR_SOURCE)
        )

        if meta.strategy in (DynamicSourceType.CNAME_HTTP_ONLY, DynamicSourceType.STATIC_FALLBACK) or (not url and not use_bgp_sync):
            return {
                "status": "skipped",
                "provider": provider_name,
                "message": f"Provider '{provider_name}' uses {meta.strategy.value}; no public range feed available.",
            }

        # Check freshness unless force=True
        if not force and existing_dataset and existing_dataset.last_checked:
            last_dt = _parse_iso_utc(existing_dataset.last_checked)
            if last_dt is not None:
                age_hours = (datetime.datetime.now(datetime.timezone.utc) - last_dt).total_seconds() / 3600.0
                if age_hours < meta.refresh_interval_hours:
                    logger.debug("[INTEL] %s feed is fresh (%.1fh old), skipping.", provider_name, age_hours)
                    return {
                        "status": "cached",
                        "provider": provider_name,
                        "age_hours": age_hours,
                        "message": "Feed is still fresh within configured interval.",
                    }

        is_service_tag = (meta.strategy == DynamicSourceType.SERVICE_TAG)
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
                if is_service_tag
                else "SubZero-IntelligenceUpdater/2.2"
            ),
            "Accept": (
                "text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8"
                if is_service_tag
                else "application/json, text/plain, */*"
            ),
            "Accept-Language": "en-US,en;q=0.9",
        }
        req_timeout = max(float(self.config.request_timeout), 15.0) if is_service_tag else self.config.request_timeout

        if use_bgp_sync:
            logger.info("[INTEL] %s BGP prefixes checked via RIPEstat AS%s", provider_name, meta.asns)
            raw_cidrs, bgp_url, bgp_ver, err_msg, all_asns_ok = self._fetch_ripestat_bgp_prefixes(provider_name, meta, headers)
            if raw_cidrs is None or (not raw_cidrs and existing_dataset):
                reason = err_msg or "RIPEstat returned 0 announced prefixes"
                msg = f"RIPEstat BGP fetch fallback for {provider_name} ({reason}). Preserving existing dataset."
                logger.warning("[INTEL] %s", msg)
                self._mark_existing_status(existing_dataset, "stale")
                if not _defer_save:
                    self.db.save_to_cache()
                return {"status": "stale_fallback", "provider": provider_name, "error": reason, "message": msg}

            if not all_asns_ok:
                # Never overwrite a multi-ASN provider's complete dataset with a partial ASN failure
                msg = f"Partial RIPEstat failure for {provider_name} ({err_msg}). Preserving existing dataset."
                logger.warning("[INTEL] %s", msg)
                self._mark_existing_status(existing_dataset, "stale")
                if not _defer_save:
                    self.db.save_to_cache()
                return {"status": "stale_fallback", "provider": provider_name, "error": err_msg, "message": msg}

            # Authoritative full-ASN sync succeeded: replace cleanly instead of pinning stale/wrong LKG seeds
            return self._commit_dataset(
                provider_name,
                meta,
                existing_dataset,
                bgp_url,
                raw_cidrs,
                bgp_ver,
                None,
                resp_source="official",
                defer_save=_defer_save,
            )

        is_service_tag_portal = (is_service_tag and "confirmation.aspx" in url)
        if existing_dataset and existing_dataset.etag and not is_service_tag_portal:
            headers["If-None-Match"] = existing_dataset.etag

        logger.info("[INTEL] %s feed checked: %s", provider_name, url)
        try:
            resp = self.session.get(
                url,
                headers=headers,
                timeout=req_timeout,
                verify=True,
            )
        except Exception as exc:
            msg = f"Network failure fetching {provider_name} ({exc}). Using last-known-good dataset."
            logger.warning("[INTEL] %s", msg)
            self._mark_existing_status(existing_dataset, "stale")
            if not _defer_save:
                self.db.save_to_cache()
            return {"status": "stale_fallback", "provider": provider_name, "error": str(exc), "message": msg}

        # Dynamic Microsoft ServiceTags discovery when source_url points to confirmation portal
        if is_service_tag_portal and resp.status_code == 200:
            raw_hdrs = getattr(resp, "headers", None) or {}
            ct = str(raw_hdrs.get("Content-Type") or raw_hdrs.get("content-type") or "").lower()
            raw_txt = getattr(resp, "text", None)
            is_already_json = ("application/json" in ct) or (isinstance(raw_txt, str) and raw_txt.lstrip().startswith("{"))
            if not is_already_json and not isinstance(raw_txt, str):
                try:
                    probe_json = resp.json()
                    is_already_json = isinstance(probe_json, dict) and "values" in probe_json
                except Exception:
                    is_already_json = False
            if not is_already_json:
                resolved_url = self._resolve_azure_servicetags_url(resp)
                if not resolved_url:
                    msg = f"Could not resolve ServiceTags JSON URL from Microsoft portal for {provider_name}."
                    logger.warning("[INTEL] %s", msg)
                    self._mark_existing_status(existing_dataset, "stale")
                    if not _defer_save:
                        self.db.save_to_cache()
                    return {"status": "stale_fallback", "provider": provider_name, "error": "portal_link_missing", "message": msg}
                url = resolved_url
                json_headers = dict(headers)
                if existing_dataset and existing_dataset.etag:
                    json_headers["If-None-Match"] = existing_dataset.etag
                try:
                    resp = self.session.get(
                        url,
                        headers=json_headers,
                        timeout=req_timeout,
                        verify=True,
                    )
                except Exception as exc:
                    msg = f"Network failure fetching {provider_name} JSON ({exc}). Using last-known-good dataset."
                    logger.warning("[INTEL] %s", msg)
                    self._mark_existing_status(existing_dataset, "stale")
                    if not _defer_save:
                        self.db.save_to_cache()
                    return {"status": "stale_fallback", "provider": provider_name, "error": str(exc), "message": msg}

        # HTTP 304 Not Modified
        if resp.status_code == 304:
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            self._mark_existing_status(existing_dataset, "healthy", last_checked=now_iso)
            if not _defer_save:
                self.db.save_to_cache()
            logger.info("[INTEL] %s unchanged (HTTP 304).", provider_name)
            return {"status": "unchanged", "provider": provider_name, "message": "Content not modified (ETag)."}

        if resp.status_code != 200:
            msg = f"HTTP {resp.status_code} received from {url}. Preserving last-known-good dataset."
            logger.warning("[INTEL] %s", msg)
            self._mark_existing_status(existing_dataset, "stale")
            if not _defer_save:
                self.db.save_to_cache()
            return {"status": "stale_fallback", "provider": provider_name, "error": f"HTTP {resp.status_code}", "message": msg}

        raw_cidrs, new_version = self._parse_feed_response(provider_name, meta.strategy, resp)
        if provider_name == "BunnyCDN":
            raw_cidrs.extend(self._fetch_bunnycdn_ipv6(headers, req_timeout))
        etag = resp.headers.get("ETag") or resp.headers.get("etag")
        return self._commit_dataset(
            provider_name,
            meta,
            existing_dataset,
            url,
            raw_cidrs,
            new_version,
            etag,
            resp_source="official",
            defer_save=_defer_save,
        )

    def update_all(self, force: bool = False) -> Dict[str, Any]:
        """Updates all registered providers that have dynamic endpoints, persisting cache once."""
        results = {}
        try:
            for name in PROVIDER_REGISTRY.keys():
                results[name] = self.update_provider(name, force=force, _defer_save=True)
        finally:
            self.db.save_to_cache()
        return results

    def refresh_on_startup(self, force: Optional[bool] = None) -> Dict[str, Any]:
        """
        Smart startup refresh: honors refresh_interval_hours (unless force=True)
        and batches disk persistence into a single atomic cache write.
        """
        if not self.config.auto_refresh_on_startup and not force:
            return {"status": "disabled", "results": {}, "changed": [], "rejected": [], "unchanged": 0, "fallback": 0}

        effective_force = bool(self.config.startup_refresh_force if force is None else force)
        cooldown_sec = max(0, int(self.config.startup_refresh_cooldown_seconds))
        now = datetime.datetime.now(datetime.timezone.utc)

        results: Dict[str, Any] = {}
        changed: List[Dict[str, Any]] = []
        rejected: List[Dict[str, Any]] = []
        unchanged = 0
        fallback = 0
        cooldown_skipped = 0

        try:
            for name, meta in PROVIDER_REGISTRY.items():
                use_bgp = not meta.source_url and getattr(meta, "supports_bgp_sync", False) and bool(meta.asns)
                if not meta.source_url and not use_bgp:
                    continue
                if meta.strategy in (DynamicSourceType.CNAME_HTTP_ONLY, DynamicSourceType.STATIC_FALLBACK):
                    continue

                ds = self.db.providers.get(name)
                if not effective_force and ds and ds.last_checked:
                    last_dt = _parse_iso_utc(ds.last_checked)
                    if last_dt is not None:
                        age_sec = (now - last_dt).total_seconds()
                        interval_sec = max(cooldown_sec, int(meta.refresh_interval_hours * 3600))
                        if age_sec < interval_sec:
                            cooldown_skipped += 1
                            results[name] = {"status": "cached", "provider": name, "message": "Feed is fresh."}
                            continue

                res = self.update_provider(name, force=effective_force, _defer_save=True)
                results[name] = res
                st = res.get("status")
                if st == "updated":
                    if res.get("added_count", 0) > 0 or res.get("removed_count", 0) > 0:
                        changed.append(res)
                    else:
                        unchanged += 1
                elif st in ("unchanged", "cached"):
                    unchanged += 1
                elif st == "rejected":
                    rejected.append(res)
                elif st == "stale_fallback":
                    fallback += 1
        finally:
            self.db.save_to_cache()

        return {
            "status": "completed",
            "results": results,
            "changed": changed,
            "rejected": rejected,
            "unchanged": unchanged,
            "fallback": fallback,
            "cooldown_skipped": cooldown_skipped,
        }

    def _parse_feed_response(
        self, provider: str, strategy: DynamicSourceType, resp: requests.Response
    ) -> Tuple[List[str], Optional[str]]:
        """Parses feed response based on provider conventions."""
        try:
            data = resp.json()
        except Exception:
            lines = [line.strip() for line in resp.text.splitlines() if line.strip() and not line.startswith("#")]
            return lines, None

        cidrs: List[str] = []
        version: Optional[str] = None

        if provider == "Cloudflare WAF":
            res_obj = data.get("result", {})
            cidrs.extend(res_obj.get("ipv4_cidrs", []))
            cidrs.extend(res_obj.get("ipv6_cidrs", []))

        elif provider in ("AWS WAF", "AWS EC2 / Compute"):
            version = str(data.get("syncToken", ""))
            prefixes = data.get("prefixes", [])
            ipv6_prefixes = data.get("ipv6_prefixes", [])
            is_waf = (provider == "AWS WAF")
            target_services = {"CLOUDFRONT", "GLOBALACCELERATOR"} if is_waf else {"EC2"}

            for p in prefixes:
                if p.get("service", "").upper() in target_services:
                    cidrs.append(p.get("ip_prefix", ""))

            for p in ipv6_prefixes:
                if p.get("service", "").upper() in target_services:
                    cidrs.append(p.get("ipv6_prefix", ""))

        elif provider in ("Google Cloud Armor", "Google Cloud (GCP)"):
            prefixes = data.get("prefixes", [])
            has_scopes = any(isinstance(p, dict) and p.get("scope") for p in prefixes)
            is_armor = (provider == "Google Cloud Armor")
            for p in prefixes:
                if not isinstance(p, dict):
                    continue
                if has_scopes:
                    scope = str(p.get("scope", "")).lower()
                    if is_armor and scope != "global":
                        continue
                    if not is_armor and scope == "global":
                        continue
                if "ipv4Prefix" in p:
                    cidrs.append(p["ipv4Prefix"])
                if "ipv6Prefix" in p:
                    cidrs.append(p["ipv6Prefix"])

        elif provider == "Fastly CDN":
            cidrs.extend(data.get("addresses", []))
            cidrs.extend(data.get("ipv6_addresses", []))

        elif provider == "BunnyCDN":
            if isinstance(data, list):
                cidrs.extend([str(item) for item in data if isinstance(item, str)])

        elif provider == "Oracle Cloud (OCI)":
            regions = data.get("regions", [])
            for r in regions:
                for cidr_obj in r.get("cidrs", []):
                    c = cidr_obj.get("cidr")
                    if c:
                        cidrs.append(c)

        elif strategy == DynamicSourceType.SERVICE_TAG or provider in ("Microsoft Azure WAF", "Microsoft Azure"):
            if data.get("changeNumber") is not None:
                version = str(data.get("changeNumber"))
            values = data.get("values", [])
            if isinstance(values, list):
                if provider == "Microsoft Azure WAF":
                    target_tags = {"azurefrontdoor.frontend", "applicationgateway"}
                    for entry in values:
                        if not isinstance(entry, dict):
                            continue
                        tag_name = str(entry.get("name") or entry.get("id") or "").lower()
                        if tag_name in target_tags:
                            props = entry.get("properties") or {}
                            cidrs.extend([str(x) for x in props.get("addressPrefixes", []) if isinstance(x, str)])
                else:
                    regional_fallback: List[str] = []
                    for entry in values:
                        if not isinstance(entry, dict):
                            continue
                        tag_name = str(entry.get("name") or entry.get("id") or "").lower()
                        props = entry.get("properties") or {}
                        prefixes = [str(x) for x in props.get("addressPrefixes", []) if isinstance(x, str)]
                        if tag_name == "azurecloud":
                            cidrs.extend(prefixes)
                        elif tag_name.startswith("azurecloud."):
                            regional_fallback.extend(prefixes)
                    if not cidrs and regional_fallback:
                        cidrs.extend(regional_fallback)

        else:
            if isinstance(data, list):
                cidrs.extend([str(x) for x in data if isinstance(x, str)])
            elif isinstance(data, dict):
                for val in data.values():
                    if isinstance(val, list):
                        cidrs.extend([str(x) for x in val if isinstance(x, str)])

        return cidrs, version

    @staticmethod
    def _resolve_azure_servicetags_url(resp: requests.Response) -> Optional[str]:
        """Extracts current ServiceTags_Public JSON download URL from Microsoft confirmation HTML."""
        text = getattr(resp, "text", None)
        if not isinstance(text, str):
            return None
        if "download.microsoft.com" not in text or "ServiceTags_Public_" not in text:
            return None
        match = _AZURE_SERVICETAG_LINK_RE.search(text)
        return match.group(0) if match else None


# Global updater instance
GLOBAL_UPDATER = IntelligenceUpdater()
