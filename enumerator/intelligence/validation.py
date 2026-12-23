"""
Feed validation and sanity checking for downloaded provider datasets.
Prevents corrupted, truncated, overly broad, private, or catastrophic drops from replacing trusted data.
"""
import ipaddress
import logging
from typing import List, Optional, Set, Tuple, Union

logger = logging.getLogger("subzero.intel.validation")

_MIN_V4_PREFIXLEN = 8
_MIN_V6_PREFIXLEN = 16
_BLOCKED_CGNAT = ipaddress.ip_network("100.64.0.0/10")


class FeedValidationError(Exception):
    """Raised when downloaded feed fails integrity or sanity checks."""
    pass


def validate_cidr_string(cidr_str: str) -> Optional[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]]:
    """
    Validates and parses a CIDR string.
    Rejects 0.0.0.0/0, ::/0, overly broad supernets (IPv4 < /8, IPv6 < /16),
    and non-global/private/reserved/CGNAT networks.
    """
    if not cidr_str or not isinstance(cidr_str, str):
        return None
    cleaned = cidr_str.strip()
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except (ValueError, TypeError):
        return None

    if net.version == 4 and net.prefixlen < _MIN_V4_PREFIXLEN:
        return None
    if net.version == 6 and net.prefixlen < _MIN_V6_PREFIXLEN:
        return None
    if not net.is_global:
        return None
    if net.version == 4 and net.overlaps(_BLOCKED_CGNAT):
        return None
    return net


def sanitize_and_deduplicate_cidrs(raw_cidrs: List[str]) -> Tuple[List[str], List[str]]:
    """
    Validates a list of CIDR strings.
    Returns (valid_cidrs, rejected_entries).
    """
    valid: List[str] = []
    seen: Set[str] = set()
    rejected: List[str] = []

    for item in raw_cidrs:
        net = validate_cidr_string(item)
        if net is None:
            rejected.append(str(item))
            continue
        canon = str(net)
        if canon not in seen:
            seen.add(canon)
            valid.append(canon)

    return valid, rejected


def validate_dataset_change(
    provider_name: str,
    new_cidrs: List[str],
    previous_cidrs: Optional[List[str]] = None,
    allow_empty: bool = False,
    max_drop_ratio: float = 0.5,
    max_growth_multiplier: float = 10.0,
    is_baseline_migration: bool = False,
) -> Tuple[bool, str]:
    """
    Validates the change between previous known-good CIDRs and the new dataset.
    Detects catastrophic drops (for prev_count >= 2) and unreasonable spikes.
    Uses a higher (but bounded) growth cap during one-time baseline -> official migrations.
    """
    if not new_cidrs and not allow_empty:
        return False, f"Feed for {provider_name} returned 0 valid CIDRs."

    if not previous_cidrs:
        return True, "Initial baseline accepted."

    prev_count = len(previous_cidrs)
    new_count = len(new_cidrs)

    # Catastrophic drop detection (exact float comparison, applies for prev_count >= 2)
    if prev_count >= 2 and new_count < prev_count * max_drop_ratio:
        msg = (
            f"Suspicious catastrophic drop for {provider_name}: "
            f"previous={prev_count} CIDRs, new={new_count} CIDRs (below {int(max_drop_ratio * 100)}% threshold). "
            f"Rejecting new dataset and preserving Last-Known-Good."
        )
        logger.warning("[INTEL] %s", msg)
        return False, msg

    # Unreasonable expansion detection (higher bounded ceiling on baseline migration)
    effective_multiplier = max(max_growth_multiplier, 500.0) if is_baseline_migration else max_growth_multiplier
    if prev_count >= 5 and new_count > prev_count * effective_multiplier:
        msg = (
            f"Suspicious catastrophic expansion for {provider_name}: "
            f"previous={prev_count} CIDRs, new={new_count} CIDRs (> {int(effective_multiplier)}x). "
            f"Flagging dataset as suspicious."
        )
        logger.warning("[INTEL] %s", msg)
        return False, msg

    return True, f"Dataset validated successfully ({prev_count} -> {new_count} CIDRs)."
