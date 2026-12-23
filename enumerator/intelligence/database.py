"""
Intelligence Database & In-Memory CIDR Lookup Engine.
Loads Last-Known-Good (LKG) datasets and overlays dynamic cached feeds.
"""
from collections import OrderedDict
import ipaddress
import json
import logging
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from enumerator.intelligence.config import GLOBAL_CONFIG, IntelligenceConfig
from enumerator.intelligence.models import (
    ProviderDataset,
)
from enumerator.intelligence.registry import get_provider

logger = logging.getLogger("subzero.intel.database")

NetworkType = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
_EntryTuple = Tuple[str, bool, bool, str, str, Dict[str, Any]]
_BucketRecord = Tuple[int, int, int, _EntryTuple]
_MAX_IP_CACHE_ENTRIES = 16384


class IntelligenceDatabase:
    """
    Thread-safe intelligence database that indexes provider CIDRs, ASNs,
    and metadata with O(1) prefix-bucketed true Longest Prefix Match lookups
    and atomic disk hot-reload.
    """

    def __init__(self, config: Optional[IntelligenceConfig] = None):
        self.config = config or GLOBAL_CONFIG
        self._lock = threading.RLock()
        self.providers: Dict[str, ProviderDataset] = {}
        # Precompiled flat lists (preserved for introspection & count metrics)
        self._ipv4_entries: List[Tuple[ipaddress.IPv4Network, str, bool, bool, str, str, Dict[str, Any]]] = []
        self._ipv6_entries: List[Tuple[ipaddress.IPv6Network, str, bool, bool, str, str, Dict[str, Any]]] = []
        # Fast integer bitmask bucket indices keyed by top prefix bits
        self._v4_cdn_buckets: Dict[int, List[_BucketRecord]] = {}
        self._v4_cdn_broad: List[_BucketRecord] = []
        self._v4_origin_buckets: Dict[int, List[_BucketRecord]] = {}
        self._v4_origin_broad: List[_BucketRecord] = []
        self._v6_cdn_buckets: Dict[int, List[_BucketRecord]] = {}
        self._v6_cdn_broad: List[_BucketRecord] = []
        self._v6_origin_buckets: Dict[int, List[_BucketRecord]] = {}
        self._v6_origin_broad: List[_BucketRecord] = []
        # Bounded LRU cache for exact IP string lookups + disk change tracking
        self._ip_cache: "OrderedDict[str, Optional[_EntryTuple]]" = OrderedDict()
        self._loaded_cache_mtime: Optional[float] = None
        self._last_stat_ts: float = 0.0
        self.load()

    def invalidate_cache(self) -> None:
        """Flushes the local IP query cache."""
        with self._lock:
            self._ip_cache.clear()

    def _get_lkg_file_path(self) -> Path:
        """Returns the path to the bundled LKG baseline JSON."""
        return Path(__file__).resolve().parent / "data" / "lkg_intelligence.json"

    def _get_cache_file_path(self) -> Path:
        """Returns the path to the dynamic cache file."""
        return Path(self.config.cache_dir) / "dynamic_intelligence.json"

    def _record_cache_mtime(self) -> None:
        cache_path = self._get_cache_file_path()
        try:
            self._loaded_cache_mtime = cache_path.stat().st_mtime if cache_path.exists() else None
        except OSError:
            self._loaded_cache_mtime = None
        self._last_stat_ts = time.monotonic()

    def _maybe_reload_cache(self) -> None:
        now = time.monotonic()
        if now - self._last_stat_ts < 2.0:
            return
        self._last_stat_ts = now
        cache_path = self._get_cache_file_path()
        try:
            current_mtime = cache_path.stat().st_mtime if cache_path.exists() else None
        except OSError:
            return
        if current_mtime != self._loaded_cache_mtime:
            self.load()

    def load(self) -> None:
        """Loads intelligence from bundled LKG baseline and overlays cached updates atomically."""
        with self._lock:
            new_providers: Dict[str, ProviderDataset] = {}
            cache_loaded_ok = False

            # 1. Load bundled LKG baseline
            lkg_path = self._get_lkg_file_path()
            if lkg_path.exists():
                try:
                    with open(lkg_path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    for name, pdata in data.get("providers", {}).items():
                        new_providers[name] = ProviderDataset(
                            provider=name,
                            category=pdata.get("category", "waf_cdn"),
                            ipv4=pdata.get("ipv4", []),
                            ipv6=pdata.get("ipv6", []),
                            asns=pdata.get("asns", []),
                            source=pdata.get("source", "baseline"),
                            source_url=pdata.get("source_url", ""),
                            last_checked=pdata.get("last_checked", ""),
                            last_changed=pdata.get("last_changed", ""),
                            etag=pdata.get("etag"),
                            version=pdata.get("version", "1.0.0"),
                            status=pdata.get("status", "healthy"),
                            provenance=pdata.get("provenance", []),
                            last_diff=pdata.get("last_diff", {}),
                        )
                    logger.debug("[INTEL] Loaded %d providers from LKG baseline.", len(new_providers))
                except Exception as e:
                    logger.error("[INTEL] Failed to load LKG baseline: %s", e)

            # 2. Overlay dynamic cache if exists
            cache_path = self._get_cache_file_path()
            if cache_path.exists():
                try:
                    with open(cache_path, "r", encoding="utf-8") as f:
                        cached_data = json.load(f)
                    for name, pdata in cached_data.get("providers", {}).items():
                        new_providers[name] = ProviderDataset(
                            provider=name,
                            category=pdata.get("category", "waf_cdn"),
                            ipv4=pdata.get("ipv4", []),
                            ipv6=pdata.get("ipv6", []),
                            asns=pdata.get("asns", []),
                            source=pdata.get("source", "dynamic_cache"),
                            source_url=pdata.get("source_url", ""),
                            last_checked=pdata.get("last_checked", ""),
                            last_changed=pdata.get("last_changed", ""),
                            etag=pdata.get("etag"),
                            version=pdata.get("version"),
                            status=pdata.get("status", "healthy"),
                            provenance=pdata.get("provenance", []),
                            last_diff=pdata.get("last_diff", {}),
                        )
                    cache_loaded_ok = True
                    logger.debug("[INTEL] Overlaid dynamic cache from %s", cache_path)
                except Exception as e:
                    logger.warning("[INTEL] Failed to load dynamic cache, using LKG: %s", e)
            else:
                cache_loaded_ok = True

            self.providers = new_providers
            if cache_loaded_ok:
                self._record_cache_mtime()
            else:
                # Do not lock in the mtime of a corrupt/half-written cache file so next check retries
                self._loaded_cache_mtime = None
                self._last_stat_ts = time.monotonic()

            self._rebuild_indices()

    def _rebuild_indices(self) -> None:
        """Compiles string CIDRs into sorted lists and fast integer-bitmask prefix buckets."""
        new_v4 = []
        new_v6 = []
        v4_cdn_b: Dict[int, List[_BucketRecord]] = {}
        v4_cdn_broad: List[_BucketRecord] = []
        v4_orig_b: Dict[int, List[_BucketRecord]] = {}
        v4_orig_broad: List[_BucketRecord] = []
        v6_cdn_b: Dict[int, List[_BucketRecord]] = {}
        v6_cdn_broad: List[_BucketRecord] = []
        v6_orig_b: Dict[int, List[_BucketRecord]] = {}
        v6_orig_broad: List[_BucketRecord] = []

        for name, dataset in self.providers.items():
            meta = get_provider(name)
            is_cdn = meta.is_cdn if meta else ("waf" in dataset.category or "cdn" in dataset.category)
            is_origin = meta.is_origin if meta else ("origin" in dataset.category or "hosting" in dataset.category)
            badge_type = meta.badge_type if meta else ("waf" if is_cdn else "origin")
            label = f"{name} (Direct Origin)" if is_origin else name

            prov_map = {p.get("cidr"): p for p in dataset.provenance if isinstance(p, dict)}

            for cidr in dataset.ipv4:
                try:
                    net = ipaddress.ip_network(cidr.strip(), strict=False)
                    if net.version != 4:
                        continue
                    provenance = prov_map.get(cidr, {"cidr": cidr, "provider": name, "source": dataset.source})
                    new_v4.append((net, name, is_cdn, is_origin, badge_type, label, provenance))
                    entry: _EntryTuple = (name, is_cdn, is_origin, badge_type, label, provenance)
                    rec: _BucketRecord = (int(net.network_address), int(net.netmask), net.prefixlen, entry)
                    if net.prefixlen >= 8:
                        key = int(net.network_address) >> 24
                        if is_cdn:
                            v4_cdn_b.setdefault(key, []).append(rec)
                        elif is_origin:
                            v4_orig_b.setdefault(key, []).append(rec)
                        else:
                            # ISP / unclassified entries still indexed under origin bucket with is_origin=False
                            v4_orig_b.setdefault(key, []).append(rec)
                    else:
                        if is_cdn:
                            v4_cdn_broad.append(rec)
                        else:
                            v4_orig_broad.append(rec)
                except Exception:
                    continue

            for cidr in dataset.ipv6:
                try:
                    net = ipaddress.ip_network(cidr.strip(), strict=False)
                    if net.version != 6:
                        continue
                    provenance = prov_map.get(cidr, {"cidr": cidr, "provider": name, "source": dataset.source})
                    new_v6.append((net, name, is_cdn, is_origin, badge_type, label, provenance))
                    entry = (name, is_cdn, is_origin, badge_type, label, provenance)
                    rec = (int(net.network_address), int(net.netmask), net.prefixlen, entry)
                    if net.prefixlen >= 16:
                        key = int(net.network_address) >> 112
                        if is_cdn:
                            v6_cdn_b.setdefault(key, []).append(rec)
                        else:
                            v6_orig_b.setdefault(key, []).append(rec)
                    else:
                        if is_cdn:
                            v6_cdn_broad.append(rec)
                        else:
                            v6_orig_broad.append(rec)
                except Exception:
                    continue

        # Longest Prefix Match (LPM): specific subnets (/24) take precedence over broad supernets (/16)
        new_v4.sort(key=lambda x: x[0].prefixlen, reverse=True)
        new_v6.sort(key=lambda x: x[0].prefixlen, reverse=True)
        for buckets in (v4_cdn_b, v4_orig_b, v6_cdn_b, v6_orig_b):
            for lst in buckets.values():
                lst.sort(key=lambda r: r[2], reverse=True)
        for lst in (v4_cdn_broad, v4_orig_broad, v6_cdn_broad, v6_orig_broad):
            lst.sort(key=lambda r: r[2], reverse=True)

        self._ipv4_entries = new_v4
        self._ipv6_entries = new_v6
        self._v4_cdn_buckets = v4_cdn_b
        self._v4_cdn_broad = v4_cdn_broad
        self._v4_origin_buckets = v4_orig_b
        self._v4_origin_broad = v4_orig_broad
        self._v6_cdn_buckets = v6_cdn_b
        self._v6_cdn_broad = v6_cdn_broad
        self._v6_origin_buckets = v6_orig_b
        self._v6_origin_broad = v6_orig_broad
        self._ip_cache.clear()

    def save_to_cache(self) -> None:
        """Atomically persists the current state to the dynamic cache file (compact JSON)."""
        with self._lock:
            cache_path = self._get_cache_file_path()
            tmp_path: Optional[Path] = None
            try:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                payload = {
                    "version": 2,
                    "providers": {k: v.to_dict() for k, v in self.providers.items()},
                }
                fd, tmp_name = tempfile.mkstemp(prefix="intel_cache_", suffix=".tmp", dir=str(cache_path.parent))
                tmp_path = Path(tmp_name)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(payload, f, separators=(",", ":"))
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(str(tmp_path), str(cache_path))
                tmp_path = None
                self._record_cache_mtime()
                logger.info("[INTEL] Saved intelligence database to %s", cache_path)
            except Exception as e:
                logger.error("[INTEL] Failed to save intelligence cache: %s", e)
                if tmp_path is not None:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass

    def update_provider_dataset(self, dataset: ProviderDataset) -> None:
        """Updates or registers a provider dataset and rebuilds lookup indices."""
        with self._lock:
            self.providers[dataset.provider] = dataset
            self._rebuild_indices()

    @staticmethod
    def _match_buckets_with_prefixlen(
        ip_int: int,
        key: int,
        buckets: Dict[int, List[_BucketRecord]],
        broad: List[_BucketRecord],
    ) -> Optional[Tuple[int, _EntryTuple]]:
        best: Optional[Tuple[int, _EntryTuple]] = None
        bucket = buckets.get(key)
        if bucket:
            for net_int, mask_int, prefixlen, entry in bucket:
                if (ip_int & mask_int) == net_int:
                    best = (prefixlen, entry)
                    break
        if broad:
            for net_int, mask_int, prefixlen, entry in broad:
                if (ip_int & mask_int) == net_int:
                    if best is None or prefixlen > best[0]:
                        best = (prefixlen, entry)
                    break
        return best

    @staticmethod
    def _match_buckets(ip_int: int, key: int, buckets: Dict[int, List[_BucketRecord]], broad: List[_BucketRecord]) -> Optional[_EntryTuple]:
        found = IntelligenceDatabase._match_buckets_with_prefixlen(ip_int, key, buckets, broad)
        return found[1] if found else None

    def _cache_put(self, ip_clean: str, value: Optional[_EntryTuple]) -> None:
        self._ip_cache[ip_clean] = value
        self._ip_cache.move_to_end(ip_clean)
        while len(self._ip_cache) > _MAX_IP_CACHE_ENTRIES:
            self._ip_cache.popitem(last=False)

    def lookup_ip(self, ip_clean: str) -> Optional[_EntryTuple]:
        """
        O(1)-bucketed TRUE cross-category Longest Prefix Match CIDR lookup for an IP string.
        Compares both CDN/WAF and Origin/ISP buckets and returns the longest matching prefix
        (CDN/WAF wins ties on equal prefixlen).
        """
        if not ip_clean:
            return None

        with self._lock:
            self._maybe_reload_cache()
            if ip_clean in self._ip_cache:
                self._ip_cache.move_to_end(ip_clean)
                return self._ip_cache[ip_clean]

            try:
                ip_obj = ipaddress.ip_address(ip_clean)
            except ValueError:
                self._cache_put(ip_clean, None)
                return None

            ip_int = int(ip_obj)
            cdn_match: Optional[Tuple[int, _EntryTuple]] = None
            orig_match: Optional[Tuple[int, _EntryTuple]] = None
            if ip_obj.version == 4:
                key = ip_int >> 24
                cdn_match = self._match_buckets_with_prefixlen(ip_int, key, self._v4_cdn_buckets, self._v4_cdn_broad)
                orig_match = self._match_buckets_with_prefixlen(ip_int, key, self._v4_origin_buckets, self._v4_origin_broad)
            elif ip_obj.version == 6:
                key = ip_int >> 112
                cdn_match = self._match_buckets_with_prefixlen(ip_int, key, self._v6_cdn_buckets, self._v6_cdn_broad)
                orig_match = self._match_buckets_with_prefixlen(ip_int, key, self._v6_origin_buckets, self._v6_origin_broad)

            match: Optional[_EntryTuple] = None
            if cdn_match and orig_match:
                # Strict Longest Prefix Match across categories; CDN breaks exact ties.
                match = cdn_match[1] if cdn_match[0] >= orig_match[0] else orig_match[1]
            elif cdn_match:
                match = cdn_match[1]
            elif orig_match:
                match = orig_match[1]

            self._cache_put(ip_clean, match)
            return match


# Global shared instance
GLOBAL_DATABASE = IntelligenceDatabase()
