"""
IP Intelligence & Cloud WAF vs. Direct Origin IP Detector.
Performs high-speed local CIDR network matching (IPv4 and IPv6), CNAME
fingerprinting, and HTTP header analysis to distinguish between CDN/WAF-protected
subdomains and direct Origin server IPs (WAF bypass targets).
"""
__author__ = "SubZero Community"

import ipaddress
import re
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple, Union

from enumerator.intelligence.database import GLOBAL_DATABASE
from enumerator.intelligence.correlation import GLOBAL_CORRELATION_ENGINE
from enumerator.intelligence.registry import PROVIDER_REGISTRY
from enumerator.net_safety import validate_strict_hostname

NetworkType = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# Pre-compiled CIDR networks for Tier-1 Enterprise CDNs & WAFs (IPv4 + IPv6)
# Sources: Official published IP ranges from Cloudflare, AWS, Azure, Google, Akamai, F5, Imperva, Fortinet, Radware, etc.
CDN_WAF_RANGES: List[Tuple[str, List[NetworkType]]] = [
    (
        "Cloudflare WAF",
        [
            # IPv4
            ipaddress.ip_network("173.245.48.0/20"),
            ipaddress.ip_network("103.21.244.0/22"),
            ipaddress.ip_network("103.22.200.0/22"),
            ipaddress.ip_network("103.31.4.0/22"),
            ipaddress.ip_network("141.101.64.0/18"),
            ipaddress.ip_network("108.162.192.0/18"),
            ipaddress.ip_network("190.93.240.0/20"),
            ipaddress.ip_network("188.114.96.0/20"),
            ipaddress.ip_network("197.234.240.0/22"),
            ipaddress.ip_network("198.41.128.0/17"),
            ipaddress.ip_network("162.158.0.0/15"),
            ipaddress.ip_network("104.16.0.0/13"),
            ipaddress.ip_network("104.24.0.0/14"),
            ipaddress.ip_network("172.64.0.0/13"),
            ipaddress.ip_network("131.0.72.0/22"),
            # IPv6
            ipaddress.ip_network("2606:4700::/32"),
            ipaddress.ip_network("2400:cb00::/32"),
            ipaddress.ip_network("2405:8100::/32"),
            ipaddress.ip_network("2405:b500::/32"),
            ipaddress.ip_network("2803:f800::/32"),
            ipaddress.ip_network("2a06:98c0::/29"),
            ipaddress.ip_network("2c0f:f248::/32"),
        ]
    ),
    (
        "AWS WAF",
        [
            # IPv4 (CloudFront & Global Accelerator Anycast)
            ipaddress.ip_network("13.32.0.0/15"),
            ipaddress.ip_network("13.35.0.0/16"),
            ipaddress.ip_network("13.224.0.0/14"),
            ipaddress.ip_network("13.249.0.0/16"),
            ipaddress.ip_network("15.158.0.0/16"),
            ipaddress.ip_network("18.64.0.0/14"),
            ipaddress.ip_network("18.154.0.0/15"),
            ipaddress.ip_network("18.160.0.0/15"),
            ipaddress.ip_network("52.84.0.0/15"),
            ipaddress.ip_network("54.182.0.0/16"),
            ipaddress.ip_network("54.192.0.0/16"),
            ipaddress.ip_network("54.230.0.0/16"),
            ipaddress.ip_network("54.239.128.0/18"),
            ipaddress.ip_network("54.240.128.0/18"),
            ipaddress.ip_network("65.8.0.0/16"),
            ipaddress.ip_network("65.9.0.0/16"),
            ipaddress.ip_network("99.84.0.0/16"),
            ipaddress.ip_network("99.86.0.0/16"),
            ipaddress.ip_network("108.138.0.0/15"),
            ipaddress.ip_network("108.156.0.0/14"),
            ipaddress.ip_network("143.204.0.0/16"),
            ipaddress.ip_network("205.251.192.0/19"),
            ipaddress.ip_network("216.137.32.0/19"),
            # IPv6
            ipaddress.ip_network("2600:9000::/28"),
            ipaddress.ip_network("2a05:d07a:a000::/40"),
            ipaddress.ip_network("2a05:d074:4000::/40"),
        ]
    ),
    (
        "Microsoft Azure WAF",
        [
            # IPv4 (Azure Front Door & Edge WAF Anycast)
            ipaddress.ip_network("13.107.246.0/24"),
            ipaddress.ip_network("13.107.213.0/24"),
            ipaddress.ip_network("13.107.246.0/23"),
            ipaddress.ip_network("13.107.238.0/23"),
            ipaddress.ip_network("204.79.197.0/24"),
            ipaddress.ip_network("13.107.4.0/24"),
            ipaddress.ip_network("13.107.6.0/24"),
            ipaddress.ip_network("13.77.161.0/24"),
            ipaddress.ip_network("52.230.152.0/24"),
            ipaddress.ip_network("52.239.152.0/24"),
            ipaddress.ip_network("150.171.0.0/16"),
            ipaddress.ip_network("13.107.128.0/22"),
            ipaddress.ip_network("13.107.64.0/18"),
            ipaddress.ip_network("20.150.0.0/16"),
            ipaddress.ip_network("20.190.128.0/18"),
            # IPv6
            ipaddress.ip_network("2620:1ec:4::/48"),
            ipaddress.ip_network("2620:1ec:a92::/48"),
            ipaddress.ip_network("2603:1061::/32"),
            ipaddress.ip_network("2a01:111:2003::/48"),
        ]
    ),
    (
        "Google Cloud Armor",
        [
            # IPv4 (Google External Global HTTP(S) Load Balancers / Cloud Armor Anycast)
            ipaddress.ip_network("34.96.0.0/16"),
            ipaddress.ip_network("34.98.0.0/16"),
            ipaddress.ip_network("34.102.0.0/16"),
            ipaddress.ip_network("34.107.0.0/16"),
            ipaddress.ip_network("34.110.0.0/16"),
            ipaddress.ip_network("34.111.0.0/16"),
            ipaddress.ip_network("34.117.0.0/16"),
            ipaddress.ip_network("34.120.0.0/16"),
            ipaddress.ip_network("34.149.0.0/16"),
            ipaddress.ip_network("34.160.0.0/16"),
            ipaddress.ip_network("35.186.192.0/18"),
            ipaddress.ip_network("35.190.0.0/17"),
            ipaddress.ip_network("35.227.192.0/18"),
            ipaddress.ip_network("35.244.128.0/17"),
            # IPv6
            ipaddress.ip_network("2600:1901::/32"),
            ipaddress.ip_network("2600:1900::/28"),
        ]
    ),
    (
        "Akamai App & API Protector",
        [
            # IPv4 - Akamai Edge Anycast networks (ARIN block is 23.192.0.0/11, not /10)
            ipaddress.ip_network("23.192.0.0/11"),
            ipaddress.ip_network("23.32.0.0/11"),
            ipaddress.ip_network("23.64.0.0/14"),
            ipaddress.ip_network("23.0.0.0/12"),
            ipaddress.ip_network("104.64.0.0/10"),
            ipaddress.ip_network("184.24.0.0/13"),
            ipaddress.ip_network("184.84.0.0/14"),
            ipaddress.ip_network("184.50.0.0/15"),
            ipaddress.ip_network("184.51.0.0/16"),
            ipaddress.ip_network("2.16.0.0/13"),
            ipaddress.ip_network("2.20.0.0/14"),
            ipaddress.ip_network("96.16.0.0/15"),
            ipaddress.ip_network("96.6.0.0/15"),
            ipaddress.ip_network("72.246.0.0/15"),
            ipaddress.ip_network("173.222.0.0/15"),
            ipaddress.ip_network("173.223.0.0/16"),
            ipaddress.ip_network("63.208.0.0/13"),
            ipaddress.ip_network("88.221.0.0/16"),
            ipaddress.ip_network("92.122.0.0/15"),
            ipaddress.ip_network("95.100.0.0/15"),
            ipaddress.ip_network("118.214.0.0/16"),
            ipaddress.ip_network("125.56.0.0/14"),
            ipaddress.ip_network("217.163.0.0/16"),
            # IPv6
            ipaddress.ip_network("2600:1400::/24", strict=False),
            ipaddress.ip_network("2600:1480::/32", strict=False),
            ipaddress.ip_network("2a02:26f0::/32", strict=False),
        ]
    ),
    (
        "F5 Distributed Cloud WAF",
        [
            # IPv4 - F5 / Volterra / Shape Anycast CIDRs
            ipaddress.ip_network("84.17.65.0/24"),
            ipaddress.ip_network("185.151.204.0/22"),
            ipaddress.ip_network("141.193.32.0/20"),
            ipaddress.ip_network("159.60.0.0/16"),
            ipaddress.ip_network("107.162.128.0/17"),
            ipaddress.ip_network("198.61.128.0/18"),
            ipaddress.ip_network("208.85.208.0/20"),
            # IPv6
            ipaddress.ip_network("2602:fd13::/36", strict=False),
            ipaddress.ip_network("2a0b:3e00::/29", strict=False),
        ]
    ),
    (
        "Imperva WAF",
        [
            # IPv4 - Imperva / Incapsula Anycast
            ipaddress.ip_network("199.83.128.0/21"),
            ipaddress.ip_network("198.143.32.0/19"),
            ipaddress.ip_network("149.126.72.0/21"),
            ipaddress.ip_network("103.28.248.0/22"),
            ipaddress.ip_network("45.64.64.0/22"),
            ipaddress.ip_network("185.11.124.0/22"),
            ipaddress.ip_network("192.230.64.0/18"),
            ipaddress.ip_network("107.154.0.0/16"),
            ipaddress.ip_network("45.223.0.0/16"),
            ipaddress.ip_network("131.153.0.0/16"),
            # IPv6
            ipaddress.ip_network("2a02:e980::/29", strict=False),
        ]
    ),
    (
        "Fortinet FortiWeb",
        [
            # IPv4 - FortiWeb Cloud & FortiGuard Anycast
            ipaddress.ip_network("154.52.0.0/16"),
            ipaddress.ip_network("208.91.112.0/21"),
            ipaddress.ip_network("173.243.128.0/20"),
            ipaddress.ip_network("66.171.120.0/24"),
            ipaddress.ip_network("204.101.4.0/24"),
            ipaddress.ip_network("12.34.240.0/20"),
            ipaddress.ip_network("96.45.32.0/20"),
        ]
    ),
    (
        "Radware Cloud WAF",
        [
            # IPv4 - Radware Cloud WAF & ShieldSquare CIDRs
            ipaddress.ip_network("192.230.128.0/18"),
            ipaddress.ip_network("207.189.96.0/19"),
            ipaddress.ip_network("185.76.64.0/22"),
            ipaddress.ip_network("64.211.0.0/18"),
            ipaddress.ip_network("209.68.0.0/18"),
        ]
    ),
    (
        "Fastly CDN",
        [
            # IPv4
            ipaddress.ip_network("151.101.0.0/16"),
            ipaddress.ip_network("199.232.0.0/16"),
            ipaddress.ip_network("146.75.0.0/16"),
            # IPv6
            ipaddress.ip_network("2a04:4e40::/32"),
            ipaddress.ip_network("2a04:4e42::/32"),
        ]
    ),
    (
        "Sucuri WAF",
        [
            ipaddress.ip_network("192.88.134.0/23"),
            ipaddress.ip_network("185.93.228.0/22"),
            ipaddress.ip_network("66.248.200.0/22"),
            ipaddress.ip_network("208.109.0.0/22"),
        ]
    ),
    (
        "Vercel Edge",
        [
            ipaddress.ip_network("76.76.21.0/24"),
            ipaddress.ip_network("76.223.126.0/24"),
        ]
    ),
    (
        "Netlify Edge",
        [
            ipaddress.ip_network("75.2.60.0/24"),
            ipaddress.ip_network("99.83.190.0/24"),
        ]
    ),
    (
        "BunnyCDN",
        [
            ipaddress.ip_network("185.244.25.0/24"),
            ipaddress.ip_network("169.150.247.0/24"),
            ipaddress.ip_network("185.180.12.0/24"),
        ]
    )
]

# Major Cloud Hosting Ranges (Direct Hosting / Origin Candidates)
CLOUD_ORIGIN_RANGES: List[Tuple[str, List[NetworkType]]] = [
    (
        "AWS EC2 / Compute",
        [
            ipaddress.ip_network("3.0.0.0/9"),
            ipaddress.ip_network("3.128.0.0/10"),
            ipaddress.ip_network("15.177.0.0/16"),
            ipaddress.ip_network("34.192.0.0/12"),
            ipaddress.ip_network("35.153.0.0/16"),
            ipaddress.ip_network("44.192.0.0/11"),
            ipaddress.ip_network("52.0.0.0/11"),
            ipaddress.ip_network("54.0.0.0/10"),
        ]
    ),
    (
        "Microsoft Azure",
        [
            ipaddress.ip_network("13.64.0.0/11"),
            ipaddress.ip_network("20.0.0.0/10"),
            ipaddress.ip_network("40.64.0.0/10"),
            ipaddress.ip_network("51.140.0.0/14"),
            ipaddress.ip_network("52.136.0.0/13"),
            ipaddress.ip_network("104.40.0.0/13"),
        ]
    ),
    (
        "Google Cloud (GCP)",
        [
            ipaddress.ip_network("34.64.0.0/11"),
            ipaddress.ip_network("34.96.0.0/12"),
            ipaddress.ip_network("35.184.0.0/13"),
            ipaddress.ip_network("35.208.0.0/12"),
            ipaddress.ip_network("35.224.0.0/12"),
            ipaddress.ip_network("35.240.0.0/13"),
        ]
    ),
    (
        "DigitalOcean",
        [
            ipaddress.ip_network("104.131.0.0/16"),
            ipaddress.ip_network("104.248.0.0/16"),
            ipaddress.ip_network("138.68.0.0/16"),
            ipaddress.ip_network("142.93.0.0/16"),
            ipaddress.ip_network("159.203.0.0/16"),
            ipaddress.ip_network("165.22.0.0/16"),
            ipaddress.ip_network("167.99.0.0/16"),
            ipaddress.ip_network("178.62.0.0/16"),
            ipaddress.ip_network("206.189.0.0/16"),
        ]
    ),
    (
        "Hetzner",
        [
            ipaddress.ip_network("88.198.0.0/16"),
            ipaddress.ip_network("136.243.0.0/16"),
            ipaddress.ip_network("144.76.0.0/16"),
            ipaddress.ip_network("168.119.0.0/16"),
            ipaddress.ip_network("178.63.0.0/16"),
        ]
    ),
    (
        "Oracle Cloud (OCI)",
        [
            ipaddress.ip_network("130.35.0.0/16"),
            ipaddress.ip_network("138.1.0.0/16"),
            ipaddress.ip_network("140.238.0.0/16"),
            ipaddress.ip_network("150.136.0.0/16"),
        ]
    ),
    (
        "Alibaba Cloud",
        [
            # Alibaba Cloud ECS — specific documented subnets instead of entire /8
            ipaddress.ip_network("47.52.0.0/14"),     # Hong Kong / AP
            ipaddress.ip_network("47.56.0.0/15"),     # Hong Kong
            ipaddress.ip_network("47.74.0.0/15"),     # Singapore / AP
            ipaddress.ip_network("47.88.0.0/14"),     # US West
            ipaddress.ip_network("47.92.0.0/14"),     # China East
            ipaddress.ip_network("47.96.0.0/11"),     # China regions
            ipaddress.ip_network("47.240.0.0/14"),    # International
            ipaddress.ip_network("47.244.0.0/15"),    # Hong Kong
            ipaddress.ip_network("47.246.0.0/15"),    # International
            ipaddress.ip_network("47.248.0.0/14"),    # International
            ipaddress.ip_network("47.254.0.0/15"),    # US / EU regions
            ipaddress.ip_network("8.208.0.0/12"),     # International compute
            ipaddress.ip_network("39.96.0.0/13"),     # China compute
            ipaddress.ip_network("39.104.0.0/14"),    # China compute
            ipaddress.ip_network("101.132.0.0/14"),   # China compute
            ipaddress.ip_network("106.14.0.0/15"),    # China Shanghai
            ipaddress.ip_network("120.24.0.0/14"),    # China Shenzhen
            ipaddress.ip_network("120.76.0.0/14"),    # China Hangzhou
            ipaddress.ip_network("121.40.0.0/13"),    # China Hangzhou
            ipaddress.ip_network("149.129.0.0/16"),   # AP / Indonesia
            ipaddress.ip_network("161.117.0.0/16"),   # AP Singapore
        ]
    ),
    (
        "Linode / Akamai Cloud",
        [
            ipaddress.ip_network("172.104.0.0/15"),
            ipaddress.ip_network("139.162.0.0/16"),
            ipaddress.ip_network("45.33.0.0/16"),
        ]
    ),
    (
        "OVHcloud",
        [
            ipaddress.ip_network("51.254.0.0/15"),
            ipaddress.ip_network("54.36.0.0/15"),
            ipaddress.ip_network("147.135.0.0/16"),
        ]
    ),
    (
        "Vultr",
        [
            ipaddress.ip_network("45.76.0.0/16"),
            ipaddress.ip_network("45.77.0.0/16"),
            ipaddress.ip_network("66.42.0.0/16"),
            ipaddress.ip_network("108.61.0.0/16"),
            ipaddress.ip_network("149.28.0.0/16"),
            ipaddress.ip_network("139.180.128.0/17"),
            ipaddress.ip_network("207.246.64.0/18"),
            ipaddress.ip_network("216.238.64.0/18"),
        ]
    ),
    (
        "Scaleway",
        [
            ipaddress.ip_network("51.15.0.0/16"),
            ipaddress.ip_network("51.158.0.0/15"),
            ipaddress.ip_network("62.210.0.0/16"),
            ipaddress.ip_network("163.172.0.0/16"),
            ipaddress.ip_network("212.47.224.0/19"),
        ]
    ),
    (
        "Tencent Cloud",
        [
            ipaddress.ip_network("43.128.0.0/11"),
            ipaddress.ip_network("49.51.0.0/16"),
            ipaddress.ip_network("119.28.0.0/15"),
            ipaddress.ip_network("129.226.0.0/16"),
            ipaddress.ip_network("150.109.0.0/16"),
        ]
    ),
    (
        "Huawei Cloud",
        [
            ipaddress.ip_network("117.78.0.0/17"),
            ipaddress.ip_network("119.3.0.0/16"),
            ipaddress.ip_network("121.36.0.0/15"),
            ipaddress.ip_network("159.138.0.0/16"),
        ]
    ),
    (
        "Contabo",
        [
            ipaddress.ip_network("161.97.64.0/18"),
            ipaddress.ip_network("194.163.128.0/17"),
            ipaddress.ip_network("173.249.0.0/17"),
            ipaddress.ip_network("144.91.64.0/18"),
            ipaddress.ip_network("207.180.192.0/18"),
        ]
    ),
    (
        "Moro Hub Cloud (Dubai Govt / DEWA)",
        [
            ipaddress.ip_network("66.220.48.0/22"),
            ipaddress.ip_network("185.66.144.0/22"),
            ipaddress.ip_network("185.238.180.0/23"),
        ]
    ),
    (
        "e& Enterprise Cloud (Etisalat UAE)",
        [
            ipaddress.ip_network("195.229.0.0/16"),
            ipaddress.ip_network("213.42.0.0/16"),
            ipaddress.ip_network("5.32.0.0/14"),
            ipaddress.ip_network("5.195.0.0/17"),
            ipaddress.ip_network("83.111.0.0/17"),
            ipaddress.ip_network("94.56.0.0/17"),
        ]
    ),
    (
        "du Enterprise Cloud (EITC UAE)",
        [
            ipaddress.ip_network("80.227.96.0/19"),
            ipaddress.ip_network("94.202.96.0/19"),
            ipaddress.ip_network("5.30.0.0/21"),
        ]
    ),
    (
        "Core42 / G42 Cloud (UAE Sovereign Cloud)",
        [
            ipaddress.ip_network("185.201.24.0/22"),
        ]
    ),
]

# Canonical Name (CNAME) Signatures for CDN & WAF providers (All 9 Enterprise WAFs)
CNAME_WAF_SIGNATURES: List[Tuple[str, str, str]] = [
    # 1. Cloudflare WAF
    ("Cloudflare WAF", "cloudflare", "cloudflare.net"),
    ("Cloudflare WAF", "cloudflare", "cloudflare.com"),
    ("Cloudflare WAF", "cloudflare", "cloudflare-custom.com"),

    # 2. AWS WAF / CloudFront
    ("AWS WAF", "aws", "cloudfront.net"),
    ("AWS WAF", "aws", "awsglobalaccelerator.com"),
    ("AWS WAF", "aws", "elb.amazonaws.com"),
    ("AWS WAF", "aws", "elasticloadbalancing.amazonaws.com"),

    # 3. Microsoft Azure WAF
    ("Microsoft Azure WAF", "azure", "azureedge.net"),
    ("Microsoft Azure WAF", "azure", "azurefd.net"),
    ("Microsoft Azure WAF", "azure", "trafficmanager.net"),
    ("Microsoft Azure WAF", "azure", "azurefd.us"),
    ("Microsoft Azure WAF", "azure", "azurewebsites.net"),

    # 4. Google Cloud Armor
    ("Google Cloud Armor", "google", "googlehosted.com"),
    ("Google Cloud Armor", "google", "ghs.googlehosted.com"),
    ("Google Cloud Armor", "google", "1e100.net"),

    # 5. Akamai App & API Protector
    ("Akamai App & API Protector", "akamai", "akamaiedge.net"),
    ("Akamai App & API Protector", "akamai", "akamai.net"),
    ("Akamai App & API Protector", "akamai", "edgekey.net"),
    ("Akamai App & API Protector", "akamai", "edgesuite.net"),
    ("Akamai App & API Protector", "akamai", "akamaitechnologies.com"),
    ("Akamai App & API Protector", "akamai", "akamai-staging.net"),

    # 6. F5 Distributed Cloud WAF
    ("F5 Distributed Cloud WAF", "f5", "f5.com"),
    ("F5 Distributed Cloud WAF", "f5", "f5edge.net"),
    ("F5 Distributed Cloud WAF", "f5", "f5cloud.net"),
    ("F5 Distributed Cloud WAF", "f5", "volterra.io"),
    ("F5 Distributed Cloud WAF", "f5", "shapehost.com"),
    ("F5 Distributed Cloud WAF", "f5", "f5distributedcloud.com"),

    # 7. Imperva WAF
    ("Imperva WAF", "imperva", "incapdns.net"),
    ("Imperva WAF", "imperva", "impervadns.net"),
    ("Imperva WAF", "imperva", "imperva.com"),

    # 8. Fortinet FortiWeb
    ("Fortinet FortiWeb", "fortinet", "fortiwebcloud.net"),
    ("Fortinet FortiWeb", "fortinet", "fortiweb-cloud.com"),
    ("Fortinet FortiWeb", "fortinet", "fortiweb.com"),
    ("Fortinet FortiWeb", "fortinet", "fortiguard.net"),
    ("Fortinet FortiWeb", "fortinet", "fortigate.com"),

    # 9. Radware Cloud WAF
    ("Radware Cloud WAF", "radware", "cwaf.radware.com"),
    ("Radware Cloud WAF", "radware", "radwarecloud.net"),
    ("Radware Cloud WAF", "radware", "radware.com"),
    ("Radware Cloud WAF", "radware", "shieldsquare.net"),

    # Additional Providers
    ("Fastly CDN", "fastly", "fastly.net"),
    ("Fastly CDN", "fastly", "fastlylb.net"),
    ("Sucuri WAF", "sucuri", "sucuri.net"),
    ("Vercel Edge", "vercel", "vercel-dns.com"),
    ("Vercel Edge", "vercel", "vercel.app"),
    ("Netlify Edge", "netlify", "netlify.app"),
    ("Netlify Edge", "netlify", "netlify.com"),
    ("BunnyCDN", "bunny", "b-cdn.net"),
    ("StackPath WAF", "stackpath", "stackpathdns.com"),
    ("StackPath WAF", "stackpath", "stackpathcdn.com"),
    ("StackPath WAF", "stackpath", "hwcdn.net"),
    ("Edgio WAF", "edgio", "edgecastcdn.net"),
    ("Edgio WAF", "edgio", "edg.io"),
    ("DDoS-Guard", "ddosguard", "ddos-guard.net"),

    # Alibaba Cloud CDN & WAF
    ("Alibaba Cloud CDN", "alibaba", "kunluncan.com"),
    ("Alibaba Cloud CDN", "alibaba", "kunlungr.com"),
    ("Alibaba Cloud CDN", "alibaba", "alikunlun.com"),
    ("Alibaba Cloud CDN", "alibaba", "alicdn.com"),
    ("Alibaba Cloud WAF", "alibaba", "aliyunwaf.com"),

    # Tencent Cloud CDN & WAF
    ("Tencent Cloud CDN", "tencent", "qcloudcdn.com"),
    ("Tencent Cloud CDN", "tencent", "myqcloud.com"),
    ("Tencent Cloud CDN", "tencent", "dnsv1.com"),
    ("Tencent Cloud CDN", "tencent", "tcdnlive.com"),

    # Huawei Cloud CDN & WAF
    ("Huawei Cloud CDN", "huawei", "cdnhwc1.com"),
    ("Huawei Cloud CDN", "huawei", "cdnhwc2.com"),
    ("Huawei Cloud CDN", "huawei", "hwclouds.com"),
    ("Huawei Cloud CDN", "huawei", "huaweicloud.com"),

    # Barracuda CloudGen WAF
    ("Barracuda WAF", "barracuda", "barracudanetworks.com"),
    ("Barracuda WAF", "barracuda", "barracuda.com"),
    ("Barracuda WAF", "barracuda", "barracudawaf.com"),

    # Citrix NetScaler ADC / AppFirewall
    ("Citrix NetScaler AppFirewall", "citrix", "netscaler.com"),
    ("Citrix NetScaler AppFirewall", "citrix", "citrix.com"),

    # ArvanCloud CDN / WAF
    ("ArvanCloud CDN", "arvancloud", "arvancloud.ir"),
    ("ArvanCloud CDN", "arvancloud", "arvancloud.com"),

    # Check Point CloudGuard AppSec / WAF (Dubai / UAE Banking & Govt)
    ("Check Point CloudGuard WAF", "checkpoint", "checkpoint.com"),
    ("Check Point CloudGuard WAF", "checkpoint", "cloudguard.app"),
    ("Check Point CloudGuard WAF", "checkpoint", "chkp.com"),

    # Palo Alto Networks Prisma Cloud / WAF (UAE Enterprise)
    ("Palo Alto Prisma WAF", "paloalto", "prismacloud.io"),
    ("Palo Alto Prisma WAF", "paloalto", "paloaltonetworks.com"),

    # AppTrana / Indusface Cloud WAF (UAE / Middle East Popular)
    ("AppTrana WAF (Indusface)", "apptrana", "indusface.net"),
    ("AppTrana WAF (Indusface)", "apptrana", "apptrana.com"),
    ("AppTrana WAF (Indusface)", "apptrana", "indusface.com"),

    # Wallarm API & Cloud WAF (Dubai DIFC / Fintech)
    ("Wallarm WAF", "wallarm", "wallarm.com"),
    ("Wallarm WAF", "wallarm", "wallarm.io"),

    # Moro Hub Sovereign Cloud (Dubai Govt / DEWA)
    ("Moro Hub Cloud (Dubai)", "morohub", "morohub.com"),
    ("Moro Hub Cloud (Dubai)", "morohub", "moro.cloud"),

    # Help AG / e& Managed WAF (UAE Enterprise)
    ("Help AG / e& Managed WAF (UAE)", "helpag", "helpag.com"),
    ("Help AG / e& Managed WAF (UAE)", "helpag", "etisalat.ae"),
    ("Help AG / e& Managed WAF (UAE)", "helpag", "eand.com"),

    # du Enterprise Cloud (UAE)
    ("du Enterprise Cloud (UAE)", "ducloud", "du.ae"),
    ("du Enterprise Cloud (UAE)", "ducloud", "ducloud.ae"),

    # Core42 / G42 Cloud (UAE Sovereign Cloud)
    ("Core42 Cloud (UAE)", "g42", "core42.ai"),
    ("Core42 Cloud (UAE)", "g42", "g42cloud.com"),

    # Modern Edge / Enterprise WAFs
    ("Tencent EdgeOne WAF", "edgeone", "edgeone.ai"),
    ("Tencent EdgeOne WAF", "edgeone", "eo-dns.com"),
    ("Tencent EdgeOne WAF", "edgeone", "cdnv1.com"),
    ("Gcore CDN / WAF", "gcore", "gcorelabs.net"),
    ("Gcore CDN / WAF", "gcore", "gcdn.co"),
    ("QUIC.cloud CDN / WAF", "quiccloud", "quicns.com"),
    ("QUIC.cloud CDN / WAF", "quiccloud", "quic.cloud"),
    ("CDN77", "cdn77", "cdn77.org"),
    ("CDN77", "cdn77", "cdn77.net"),
    ("CacheFly CDN", "cachefly", "cachefly.net"),
    ("KeyCDN", "keycdn", "kxcdn.com"),
    ("Fly.io Edge", "fly", "fly.dev"),
    ("Fly.io Edge", "fly", "edgeapp.net"),
    ("Render Edge", "render", "onrender.com"),
    ("Railway Edge", "railway", "up.railway.app"),
    ("Railway Edge", "railway", "railway.app"),
]


# Ordered keyword → badge type mapping (replaces 60-line if/elif chain)
_BADGE_KEYWORDS: List[Tuple[str, str]] = [
    ("cloudflare", "cloudflare"), ("aws", "aws"), ("cloudfront", "aws"),
    ("azure", "azure"), ("google", "google"), ("cloud armor", "google"),
    ("akamai", "akamai"), ("f5", "f5"), ("shape", "f5"), ("volterra", "f5"),
    ("imperva", "imperva"), ("incapsula", "imperva"),
    ("fortinet", "fortinet"), ("fortiweb", "fortinet"),
    ("radware", "radware"), ("fastly", "fastly"), ("sucuri", "sucuri"),
    ("vercel", "vercel"), ("netlify", "netlify"), ("bunny", "bunny"),
    ("datadome", "datadome"),
    ("perimeterx", "perimeterx"), ("human security", "perimeterx"),
    ("modsecurity", "modsecurity"), ("mod_security", "modsecurity"), ("owasp", "modsecurity"),
    ("wordfence", "wordfence"),
    ("reblaze", "reblaze"),
    ("stackpath", "stackpath"), ("highwinds", "stackpath"),
    ("edgio", "edgio"), ("edgecast", "edgio"),
    ("ddos-guard", "ddosguard"), ("ddosguard", "ddosguard"),
    ("alibaba", "alibaba"), ("aliyun", "alibaba"),
    ("tencent", "tencent"), ("qcloud", "tencent"),
    ("huawei", "huawei"), ("barracuda", "barracuda"),
    ("citrix", "citrix"), ("netscaler", "citrix"),
    ("arvancloud", "arvancloud"),
    ("checkpoint", "checkpoint"), ("cloudguard", "checkpoint"),
    ("paloalto", "paloalto"), ("prisma", "paloalto"),
    ("apptrana", "apptrana"), ("indusface", "apptrana"),
    ("wallarm", "wallarm"),
    ("morohub", "morohub"), ("moro", "morohub"),
    ("helpag", "helpag"), ("etisalat", "helpag"), ("e&", "helpag"),
    ("ducloud", "ducloud"), ("du ", "ducloud"),
    ("g42", "g42"), ("core42", "g42"),
    ("sigsci", "sigsci"), ("next-gen waf", "sigsci"),
    ("edgeone", "edgeone"), ("gcore", "gcore"),
    ("safeline", "safeline"), ("coraza", "coraza"), ("naxsi", "naxsi"),
    ("quic", "quiccloud"), ("cdn77", "cdn77"), ("cachefly", "cachefly"),
    ("keycdn", "keycdn"), ("qrator", "qrator"), ("stormwall", "stormwall"),
    ("nsfocus", "nsfocus"), ("sangfor", "sangfor"),
    ("fly.io", "fly"), ("render", "render"), ("railway", "railway"),
]

_SET_COOKIE_NAME_RE = re.compile(r"(?:^|[;,\n\r]\s*)([A-Za-z0-9_.-]+)=")
_COOKIE_ATTR_NAMES = frozenset({
    "path", "domain", "expires", "max-age", "secure", "httponly",
    "samesite", "priority", "partitioned", "version", "comment",
})
_F5_TS_COOKIE_RE = re.compile(r"^ts0[0-9a-f]{7,}(?:_\d+)?$")
_FASTLY_CACHE_NODE_RE = re.compile(r"\bcache-[a-z]{3}\d+")
_WORD_F5_RE = re.compile(r"(?:^|[\s/(\-_])f5(?:[\s/)\-_]|$)", re.I)
_WORD_EAND_RE = re.compile(r"(?:^|[\s/(\-_])eand(?:[\s/)\-_]|$)", re.I)


def _merge_headers_lower(headers: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """Lowercases HTTP header keys and merges duplicate case-variant keys safely."""
    merged: Dict[str, str] = {}
    for k, v in (headers or {}).items():
        kl = str(k).lower()
        val = str(v)
        if kl in merged and merged[kl]:
            sep = "; " if kl == "set-cookie" else ", "
            merged[kl] = f"{merged[kl]}{sep}{val}"
        else:
            merged[kl] = val
    return merged


def _extract_cookie_tokens(headers_lower: Dict[str, str]) -> set:
    """Extracts lowercase cookie names strictly from Set-Cookie (excludes header names & cookie attributes)."""
    tokens = set()
    set_cookie = headers_lower.get("set-cookie", "")
    if set_cookie:
        for part in re.split(r"[\r\n]+", set_cookie):
            for match in _SET_COOKIE_NAME_RE.finditer(part.lower()):
                name = match.group(1).strip()
                if name and name not in _COOKIE_ATTR_NAMES:
                    tokens.add(name)
    return tokens


def _badge_type_for_provider(name: str) -> str:
    """Maps provider name to its badge type (prefers PROVIDER_REGISTRY exact match)."""
    try:
        from enumerator.intelligence.registry import get_provider
        meta = get_provider(name)
        if meta and meta.badge_type:
            return meta.badge_type
    except Exception:
        pass
    n = name.lower()
    for keyword, badge in _BADGE_KEYWORDS:
        if keyword in n:
            return badge
    return "waf"


_TLS_WAF_FINGERPRINTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("Cloudflare WAF", "cloudflare", ("sni.cloudflaressl.com", "cloudflare.com", "cloudflare.net", "cloudflare")),
    ("Imperva WAF", "imperva", ("incapsula", "imperva")),
    ("Akamai App & API Protector", "akamai", ("akamaized.net", "edgekey.net", "edgesuite.net", "akamai")),
    ("Fastly CDN", "fastly", ("fastly.net", "fastly.com", "fastly, inc")),
    ("Sucuri WAF", "sucuri", ("sucuri.net", "cloudproxy.sucuri")),
    ("AWS WAF", "aws", ("cloudfront.net",)),
    ("Microsoft Azure WAF", "azure", ("azurefd.net", "azureedge.net")),
    ("Gcore CDN / WAF", "gcore", ("gcore.com", "gcorelabs.net", "gcdn.co")),
    ("BunnyCDN", "bunny", ("b-cdn.net", "bunnycdn")),
    ("DDoS-Guard", "ddosguard", ("ddos-guard",)),
    ("QUIC.cloud CDN / WAF", "quiccloud", ("quic.cloud", "quicns.com")),
    ("CDN77", "cdn77", ("cdn77.org", "cdn77.net")),
    ("KeyCDN", "keycdn", ("kxcdn.com",)),
    ("CacheFly CDN", "cachefly", ("cachefly.net",)),
    ("Qrator WAF / DDoS", "qrator", ("qrator",)),
    ("StormWall WAF / DDoS", "stormwall", ("stormwall",)),
    ("Fly.io Edge", "fly", ("fly.dev", "edgeapp.net")),
)


def _is_cloudflare_origin_ca(tls_info: Dict[str, Any]) -> bool:
    """Detects Cloudflare Origin CA certs installed directly on an origin server (NOT an edge WAF!)."""
    issuer_cn = str(tls_info.get("issuer_cn") or "").lower()
    issuer_org = str(tls_info.get("issuer_org") or "").lower()
    return (
        "origin ssl certificate authority" in issuer_cn
        or "origin pull" in issuer_cn
        or ("cloudflare" in issuer_cn and "origin" in issuer_cn)
        or ("cloudflare" in issuer_org and "origin" in issuer_cn)
    )


def match_waf_from_tls(tls_info: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """
    Detects CDN/WAF vendor hints from X.509 certificate Issuer, Subject, or SAN fields.
    Explicitly flags Cloudflare Origin CA certs as is_origin_ca=True (direct-origin indicator).
    """
    if not isinstance(tls_info, dict):
        return None

    if _is_cloudflare_origin_ca(tls_info):
        return {
            "waf_provider": "Cloudflare Origin CA (Direct Origin)",
            "badge_type": "origin",
            "evidence": "TLS Certificate issued by Cloudflare Origin CA (indicates direct origin server!)",
            "is_origin_ca": True,
            "detected_via": "tls_cert",
        }

    issuer_blob = f"{tls_info.get('issuer_cn') or ''} {tls_info.get('issuer_org') or ''}".lower()
    sans_list = [str(s).strip().lower().rstrip(".") for s in (tls_info.get("sans") or []) if s]
    subject_cn = str(tls_info.get("subject_cn") or "").strip().lower().rstrip(".")
    host_candidates = [h for h in [subject_cn, *sans_list] if h]

    def _matches_domain_suffix(host: str, needle: str) -> bool:
        h = host[2:] if host.startswith("*.") else host
        return h == needle or h.endswith(f".{needle}")

    for provider, badge, needles in _TLS_WAF_FINGERPRINTS:
        for needle in needles:
            if "." in needle:
                if any(_matches_domain_suffix(h, needle) for h in host_candidates) or needle in issuer_blob:
                    return {
                        "waf_provider": provider,
                        "badge_type": badge,
                        "evidence": f"TLS Certificate match ({needle})",
                        "detected_via": "tls_cert",
                        "is_passive_hint": True,
                    }
            else:
                # For bare vendor words, only inspect Issuer org/CN to avoid customer domains like "cloudflare-origin.example.com"
                if issuer_blob and re.search(rf"\b{re.escape(needle)}\b", issuer_blob):
                    return {
                        "waf_provider": provider,
                        "badge_type": badge,
                        "evidence": f"TLS Issuer match ({needle})",
                        "detected_via": "tls_cert",
                        "is_passive_hint": True,
                    }
    return None


def detect_waf_from_http(
    headers: Optional[Dict[str, str]] = None,
    body: str = "",
    status_code: int = 0,
    tls_info: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Detects WAF / Cloud Security platforms from HTTP response headers, Set-Cookie tokens,
    NEL/Report-To/Server-Timing leaks, TLS cert metadata, status codes, and challenge pages.
    """
    h = _merge_headers_lower(headers)
    server = h.get('server', '').lower()
    via = h.get('via', '').lower()
    nel_blob = f"{h.get('nel', '')} {h.get('report-to', '')}".lower()
    timing_blob = h.get('server-timing', '').lower()
    body_lower = (body or '').lower()
    cookies = _extract_cookie_tokens(h)
    is_blocked = (status_code in (403, 406, 429, 503))

    matches: List[Dict[str, Any]] = []
    by_provider: Dict[str, Dict[str, Any]] = {}

    def _add(
        provider: str,
        badge: str,
        evidence: str,
        blocked: bool = False,
        tier: int = 1,
        *,
        is_cdn_only: bool = False,
        is_passive_hint: bool = False,
        is_origin_ca: bool = False,
        detected_via: str = "http",
    ) -> None:
        existing = by_provider.get(provider)
        if existing:
            if evidence and evidence not in existing['evidences']:
                existing['evidences'].append(evidence)
            existing['is_blocked'] = existing['is_blocked'] or blocked
            existing['tier'] = min(existing['tier'], tier)
            existing['is_cdn_only'] = existing['is_cdn_only'] and is_cdn_only
            existing['is_passive_hint'] = existing['is_passive_hint'] and is_passive_hint
            return
        entry = {
            'waf_provider': provider,
            'badge_type': badge,
            'evidences': [evidence] if evidence else [],
            'is_blocked': blocked,
            'tier': tier,
            'is_cdn_only': is_cdn_only,
            'is_passive_hint': is_passive_hint,
            'is_origin_ca': is_origin_ca,
            'detected_via': detected_via,
        }
        by_provider[provider] = entry
        matches.append(entry)

    # 1. Akamai App & API Protector
    ak_cookies = any(c in ('ak_bmsc', 'bm_sz', '_abck', 'bm_mi', 'bm_sv') for c in cookies)
    ak_hdrs = (
        'akamai-grn' in h or 'x-akamai-request-id' in h or 'x-akamai-session-info' in h
        or 'x-akamai-transformed' in h or 'x-check-cacheable' in h
        or 'akamai' in server or 'akamaighost' in server
    )
    ak_block_body = (
        'unauthorized request blocked' in body_lower
        or ('reference #' in body_lower and 'access denied' in body_lower and ('edgesuite.net' in body_lower or 'akamai' in body_lower))
    )
    if ak_hdrs or ak_cookies or ak_block_body:
        if 'akamai-grn' in h:
            ev = 'Akamai-GRN header'
        elif ak_cookies and not ak_hdrs and not ak_block_body:
            ev = 'Akamai Bot Manager Set-Cookie'
        elif ak_block_body and not ak_hdrs:
            ev = 'Title: Unauthorized Request Blocked (Akamai signature)'
        else:
            ev = f'Server: {h.get("server", "Akamai")}'
        ak_blocked = is_blocked or ak_block_body or 'access denied' in body_lower
        _add('Akamai App & API Protector', 'akamai', ev, blocked=ak_blocked, tier=0 if ak_block_body else 1)

    # 2. Cloudflare WAF (including NEL/Report-To leaks, Turnstile, Waiting Room, Error 1003)
    cf_hdrs = 'cf-ray' in h or 'cloudflare' in server or 'cf-cache-status' in h or 'cf-mitigated' in h or 'cf-chl-bypass' in h or 'cf-chl-out' in h
    cf_nel_leak = 'cloudflare.com' in nel_blob or 'cloudflare' in timing_blob
    cf_cookies = any(c in ('__cf_bm', 'cf_clearance', '__cflb', 'cf_ob_info', 'cf_use_ob', '__cfruid', '__cfwaitingroom') for c in cookies)
    cf_challenge_body = (
        'attention required! | cloudflare' in body_lower
        or 'cf-browser-verification' in body_lower
        or 'cloudflare ray id' in body_lower
        or '_cf_chl_opt' in body_lower
        or '/cdn-cgi/challenge-platform/' in body_lower
        or 'challenges.cloudflare.com' in body_lower
        or 'cf-turnstile' in body_lower
        or ('direct ip access not allowed' in body_lower and 'cloudflare' in body_lower)
        or ('just a moment...' in body_lower and 'cloudflare' in body_lower)
    )
    if cf_hdrs or cf_cookies or cf_challenge_body or cf_nel_leak:
        cf_mitigated = 'cf-mitigated' in h
        if cf_mitigated:
            ev = 'cf-mitigated header'
        elif cf_hdrs:
            ev = 'cf-ray / Server: cloudflare'
        elif cf_nel_leak and not cf_cookies and not cf_challenge_body:
            ev = 'NEL/Report-To header leak (cloudflare.com)'
        elif cf_cookies and not cf_challenge_body:
            ev = 'Cloudflare Bot/Clearance cookie'
        else:
            ev = 'Cloudflare challenge/Error-1003 page body'
        cf_blocked = is_blocked or cf_mitigated or cf_challenge_body
        passive_only = bool(cf_nel_leak and not cf_hdrs and not cf_cookies and not cf_challenge_body)
        _add(
            'Cloudflare WAF', 'cloudflare', ev, blocked=cf_blocked,
            tier=0 if (cf_mitigated or cf_challenge_body) else (2 if passive_only else 1),
            is_passive_hint=passive_only,
        )

    # 3. AWS WAF / CloudFront (distinguish ELB stickiness cookies from WAF)
    aws_waf_action = h.get('x-amzn-waf-action', '').lower()
    aws_waf_hdrs = 'x-amzn-waf-action' in h or any(k.startswith('x-amz-waf-') for k in h)
    aws_waf_cookie = 'aws-waf-token' in cookies
    aws_waf_body = (
        'request blocked by aws waf' in body_lower
        or 'captcha.awswaf.com' in body_lower
        or 'awswafintegration' in body_lower
    )
    aws_cf_cdn = (
        'x-amz-cf-id' in h or 'x-amz-cf-pop' in h or 'cloudfront' in server
        or 'cloudfront' in via or 'cloudfront' in h.get('x-cache', '').lower()
    )
    aws_elb_only = (
        not aws_waf_hdrs and not aws_waf_cookie and not aws_waf_body and not aws_cf_cdn
        and ('awselb' in server or any(c in ('awsalb', 'awsalbcors', 'awselb') for c in cookies))
    )
    if aws_waf_hdrs or aws_waf_cookie or aws_waf_body or aws_cf_cdn:
        aws_tier = 0 if (aws_waf_hdrs or aws_waf_body) else (1 if aws_waf_cookie else 2)
        ev = 'AWS WAF challenge/block' if (aws_waf_hdrs or aws_waf_body) else ('aws-waf-token cookie' if aws_waf_cookie else 'x-amz-cf-id / CloudFront header')
        aws_blocked = is_blocked or aws_waf_body or aws_waf_action in ('block', 'captcha', 'challenge')
        _add('AWS WAF', 'aws', ev, blocked=aws_blocked, tier=aws_tier, is_cdn_only=(aws_cf_cdn and not (aws_waf_hdrs or aws_waf_cookie or aws_waf_body)))
    elif aws_elb_only:
        _add('AWS EC2 / Compute', 'origin', 'AWS ELB/ALB load-balancer header/cookie (no WAF header)', blocked=False, tier=2, is_cdn_only=True, is_passive_hint=True)

    # 4. Microsoft Azure WAF / Front Door / Application Gateway
    az_hdrs = (
        'x-azure-ref' in h or 'x-ms-ref' in h or 'x-azure-fdid' in h
        or 'x-fd-int-roxy-correlationid' in h or 'x-azure-requestchain' in h
        or 'azure' in server or 'application-gateway' in server
    )
    az_cookies = any(c in ('applicationgatewayaffinity', 'applicationgatewayaffinitycors') for c in cookies)
    az_body = ('azure front door' in body_lower and is_blocked) or 'microsoft-azure-application-gateway' in body_lower
    if az_hdrs or az_cookies or az_body:
        _add('Microsoft Azure WAF', 'azure', 'x-azure-ref / Azure WAF header', blocked=is_blocked or 'azure front door' in body_lower, tier=0 if az_body else 1)

    # 5. Google Cloud Armor (require Cloud Armor body or GSE/Google Frontend + 403)
    if 'cloud armor' in body_lower and is_blocked:
        _add('Google Cloud Armor', 'google', 'Google Cloud Armor block body', blocked=True, tier=0)
    elif ('google' in via and ('gse' in server or 'google frontend' in server)) or ('server' in h and ('gse' in server or 'google frontend' in server) and status_code == 403):
        ev = 'Via: 1.1 google / GSE' if 'via' in h else 'Google Frontend 403 Security Policy'
        _add('Google Cloud Armor', 'google', ev, blocked=(status_code == 403), tier=1 if status_code == 403 else 2, is_cdn_only=(status_code != 403))

    # 6. F5 Distributed Cloud WAF / BIG-IP ASM
    f5_hdrs = (
        any(k.startswith('x-f5-') or k.startswith('x-shape-') for k in h)
        or 'x-wa-info' in h or 'bigip' in server or bool(_WORD_F5_RE.search(server))
        or 'bigip' in h.get('x-powered-by', '').lower()
    )
    f5_cookies = any(
        c.startswith('bigipserver') or c.startswith('f5avr') or c == 'f5_cspm' or bool(_F5_TS_COOKIE_RE.match(c))
        for c in cookies
    )
    f5_body = (
        'the requested url was rejected' in body_lower
        and ('support id' in body_lower or is_blocked)
        and 'nginx app protect' not in body_lower
        and 'nginx' not in server
    )
    if f5_hdrs or f5_cookies or f5_body:
        ev = 'F5 / BigIP header' if f5_hdrs else ('F5 BIG-IP / ASM Set-Cookie' if f5_cookies else 'F5 BIG-IP ASM block page')
        _add('F5 Distributed Cloud WAF', 'f5', ev, blocked=is_blocked or f5_body, tier=0 if f5_body else 1)

    # 7. Imperva WAF / Incapsula
    imp_hdrs = 'x-iinfo' in h or ('x-cdn' in h and ('incapsula' in h['x-cdn'].lower() or 'imperva' in h['x-cdn'].lower())) or 'incapsula' in server
    imp_cookies = any(c.startswith('incap_ses_') or c.startswith('visid_incap_') or c == 'reese84' or c.startswith('nlbi_') for c in cookies)
    imp_body = 'incapsula incident id' in body_lower or '/_incapsula_resource' in body_lower
    if imp_hdrs or imp_cookies or imp_body:
        ev = 'X-Iinfo / Incapsula header' if imp_hdrs else ('Imperva Incapsula Set-Cookie' if imp_cookies else 'Imperva block page body')
        _add('Imperva WAF', 'imperva', ev, blocked=is_blocked or imp_body, tier=0 if imp_body else 1)

    # 8. Fortinet FortiWeb
    forti_hdrs = 'fortiweb' in server or any('fortiwaf' in k or 'fortiwaf' in v.lower() for k, v in h.items())
    forti_cookies = any(c.startswith('fortiwaf') for c in cookies)
    forti_body = 'fortiweb' in body_lower and ('attack id' in body_lower or 'web page blocked' in body_lower or is_blocked)
    if forti_hdrs or forti_cookies or forti_body:
        _add('Fortinet FortiWeb', 'fortinet', 'FortiWeb server / cookie header', blocked=is_blocked or forti_body, tier=0 if forti_body else 1)

    # 9. Radware Cloud WAF
    rad_hdrs = any(k.startswith('x-rdwr-') or 'rdwr' in k for k in h) or 'radware' in server
    rad_body = 'unauthorized access - radware' in body_lower or ('radware' in body_lower and 'case number' in body_lower)
    if rad_hdrs or rad_body:
        _add('Radware Cloud WAF', 'radware', 'X-RDWR header' if rad_hdrs else 'Radware block page body', blocked=is_blocked or rad_body, tier=0 if rad_body else 1)

    # 10. DataDome Bot / WAF
    dd_hdrs = 'x-datadome' in h or any(k.startswith('x-datadome-') for k in h) or 'datadome' in server
    dd_cookies = 'datadome' in cookies
    dd_body = 'geo.captcha-delivery.com' in body_lower or 'captcha-delivery.com' in body_lower
    if dd_hdrs or dd_cookies or dd_body:
        dd_blocked = is_blocked or dd_body or (h.get('x-datadome', '').lower() in ('protected', 'blocked') and is_blocked)
        _add('DataDome WAF', 'datadome', 'DataDome header / cookie / captcha' if (dd_hdrs or dd_body) else 'datadome Set-Cookie', blocked=dd_blocked, tier=0 if (dd_blocked or dd_body) else 1)

    # 11. PerimeterX / HUMAN Security
    px_hdrs = 'x-px' in h or any(k.startswith('x-px-') for k in h)
    px_cookies = any(c in ('_px', '_px2', '_px3', '_pxhd', '_pxvid', '_pxff_fp', '_pxde') for c in cookies)
    px_body = 'px-captcha' in body_lower or ('perimeterx' in body_lower and ('access to this page has been denied' in body_lower or is_blocked))
    if px_hdrs or px_cookies or px_body:
        _add('PerimeterX WAF', 'perimeterx', 'PerimeterX / HUMAN header, cookie or captcha', blocked=is_blocked or 'px-captcha' in body_lower or 'access to this page has been denied' in body_lower, tier=0 if px_body else 1)

    # 12. Sucuri WAF
    suc_hdrs = 'x-sucuri-id' in h or 'x-sucuri-cache' in h or 'x-sucuri-block' in h or 'sucuri' in server
    suc_body = 'sucuri website firewall' in body_lower or 'cloudproxy@sucuri.net' in body_lower
    if suc_hdrs or suc_body:
        _add('Sucuri WAF', 'sucuri', 'X-Sucuri header / CloudProxy signature', blocked=is_blocked or 'x-sucuri-block' in h or suc_body, tier=0 if ('x-sucuri-block' in h or suc_body) else 1)

    # 13. Wordfence WAF (tier 0 strictly when blocked/generated block page)
    wf_hdr = 'x-wordfence-blocked' in h or 'wordfence' in server
    wf_body = 'generated by wordfence' in body_lower or ('your access to this site has been limited' in body_lower and 'wordfence' in body_lower)
    if wf_hdr or wf_body:
        wf_blk = is_blocked or wf_body or 'x-wordfence-blocked' in h
        _add('Wordfence WAF', 'wordfence', 'Wordfence block page / header', blocked=wf_blk, tier=0 if wf_blk else 1)

    # 14. ModSecurity / OWASP CRS
    modsec_hdr = 'mod_security' in server or 'modsecurity' in server or 'mod_security' in h.get('x-powered-by', '').lower()
    modsec_body = ('mod_security' in body_lower or 'modsecurity' in body_lower) and is_blocked
    if modsec_hdr or modsec_body:
        mod_blk = is_blocked or modsec_body
        _add('ModSecurity WAF', 'modsecurity', 'ModSecurity / OWASP CRS signature', blocked=mod_blk, tier=0 if mod_blk else 1)

    # 15. Reblaze WAF
    rbz_hdr = 'reblaze' in server or 'rbz-id' in h or any(k.startswith('x-rbz') for k in h)
    rbz_cookie = 'rbzid' in cookies or 'rbzsessionid' in cookies
    if rbz_hdr or rbz_cookie:
        _add('Reblaze WAF', 'reblaze', 'Reblaze header / rbzid cookie', blocked=is_blocked, tier=1)

    # 16. Barracuda CloudGen WAF
    if any(c in ('barra_counter_session', 'bni__barracuda_lb_cookie', 'bni_persistence') for c in cookies) or 'barracuda' in server:
        _add('Barracuda WAF', 'barracuda', 'Barracuda server / cookie header', blocked=is_blocked, tier=1)

    # 17. Citrix NetScaler AppFirewall (strict prefix match for NSC_)
    if 'citrix_ns_id' in cookies or any(c.startswith(('ns_af', 'nsc_')) for c in cookies) or 'netscaler' in server:
        _add('Citrix NetScaler AppFirewall', 'citrix', 'NetScaler cookie / server header', blocked=is_blocked, tier=1)

    # 18. StackPath WAF / Highwinds
    sp_hdrs = 'x-sp-url' in h or 'stackpath' in server or 'highwinds' in server or ('x-hw' in h and 'stackpath' in body_lower)
    sp_body = 'you are being blocked by stackpath' in body_lower or ('stackpath' in body_lower and 'website owner' in body_lower and is_blocked)
    if sp_hdrs or sp_body:
        _add('StackPath WAF', 'stackpath', 'StackPath / Highwinds header or block body', blocked=is_blocked or sp_body, tier=0 if sp_body else 1)

    # 19. Edgio / Edgecast WAF
    if server.startswith(('ecacc', 'ecs (', 'ecd (')) or 'x-ec-custom-error' in h or 'edgio' in server:
        _add('Edgio WAF', 'edgio', f'Edgio / Edgecast Server: {h.get("server", "Edgecast")}', blocked=is_blocked, tier=1)

    # 20. DDoS-Guard
    ddg_cookie = any(c in ('__ddg1_', '__ddg2_', '__ddg5_', '__ddg8_', '__ddg9_', '__ddgid_', '__ddgmark_') for c in cookies)
    if 'ddos-guard' in server or ddg_cookie:
        _add('DDoS-Guard', 'ddosguard', 'DDoS-Guard server / __ddg cookie', blocked=is_blocked, tier=1)

    # 21. Fastly CDN
    fastly_served_by = 'x-served-by' in h and bool(_FASTLY_CACHE_NODE_RE.search(h['x-served-by'].lower())) and 'x-timer' in h
    if 'x-fastly-request-id' in h or 'fastly-debug-digest' in h or 'fastly-io-info' in h or 'fastly' in server or fastly_served_by:
        _add('Fastly CDN', 'fastly', 'Fastly x-served-by / x-fastly-request-id', blocked=is_blocked, tier=2, is_cdn_only=True)

    # 22. Vercel Edge
    if 'x-vercel-id' in h or 'x-vercel-cache' in h or 'vercel' in server:
        _add('Vercel Edge', 'vercel', 'x-vercel-id / Vercel Edge header', blocked=is_blocked, tier=2, is_cdn_only=True)

    # 23. Netlify Edge
    if 'x-nf-request-id' in h or 'netlify' in server:
        _add('Netlify Edge', 'netlify', 'x-nf-request-id / Netlify Edge header', blocked=is_blocked, tier=2, is_cdn_only=True)

    # 24. Bunny Shield WAF & BunnyCDN
    if 'cdn-shield' in h or 'bunny-shield' in h or ('bunny shield' in body_lower and is_blocked):
        _add('Bunny Shield WAF', 'bunny', 'Bunny Shield header / block page', blocked=is_blocked, tier=0 if is_blocked else 1)
    if ('cdn-requestid' in h and 'cdn-pullzone' in h) or 'bunnycdn' in server or bool(re.search(r"\bbunnycdn\b", timing_blob)):
        _add('BunnyCDN', 'bunny', 'BunnyCDN header / Server', blocked=is_blocked, tier=2, is_cdn_only=True)

    # 24b. Fastly Next-Gen WAF (Signal Sciences), Tencent EdgeOne, Gcore, SafeLine, Coraza, NAXSI
    if 'x-sigsci-edgemodule' in h or 'x-sigsci-requestid' in h or 'sigsci' in server:
        _add('Fastly Next-Gen WAF', 'sigsci', 'Signal Sciences (x-sigsci) header', blocked=is_blocked or status_code == 406, tier=0 if status_code in (403, 406) else 1)

    if 'eo-log-uuid' in h or 'eo-pages' in h or 'x-eo-status' in h or 'edgeone' in server:
        _add('Tencent EdgeOne WAF', 'edgeone', 'Tencent EdgeOne header / Server', blocked=is_blocked, tier=1)

    if 'x-id-fe' in h or 'gcore' in h.get('x-cached-by', '').lower() or 'gcore' in server:
        _add('Gcore CDN / WAF', 'gcore', 'Gcore CDN / WAF header or Server', blocked=is_blocked, tier=1)

    if 'x-sl-waf' in h or 'sl-waf' in h or ('safeline' in body_lower and 'chaitin' in body_lower and is_blocked):
        _add('SafeLine WAF', 'safeline', 'SafeLine (Chaitin) WAF signature', blocked=is_blocked, tier=0 if is_blocked else 1)

    if any(k.startswith('x-coraza') for k in h) or 'coraza' in server or ('blocked by coraza' in body_lower and is_blocked):
        _add('Coraza WAF', 'coraza', 'Coraza WAF header / block signature', blocked=is_blocked, tier=0 if is_blocked else 1)

    if 'x-naxsi-sig' in h or ('blocked by naxsi' in body_lower and is_blocked):
        _add('NAXSI WAF', 'naxsi', 'NAXSI WAF signature', blocked=is_blocked, tier=0 if is_blocked else 1)

    # 24c. Global CDNs, Scrubbing WAFs & Modern PaaS Edges
    if 'x-qc-pop' in h or 'x-qc-cache' in h or 'quic.cloud' in via or 'quic-cloud' in server:
        _add('QUIC.cloud CDN / WAF', 'quiccloud', 'QUIC.cloud header / POP signature', blocked=is_blocked, tier=1)

    if 'x-77-cache' in h or 'x-77-pop' in h or 'x-77-age' in h or 'cdn77' in server or 'cdn77' in via:
        _add('CDN77', 'cdn77', 'CDN77 header / Server', blocked=is_blocked, tier=2, is_cdn_only=True)

    if ('x-cf1' in h and 'x-cf2' in h) or 'cachefly' in server or 'cachefly' in via:
        _add('CacheFly CDN', 'cachefly', 'CacheFly header / Server', blocked=is_blocked, tier=2, is_cdn_only=True)

    if 'keycdn' in server or 'kxcdn' in via:
        _add('KeyCDN', 'keycdn', 'KeyCDN header / Server', blocked=is_blocked, tier=2, is_cdn_only=True)

    if 'qrator' in server or 'x-qrator-request-id' in h or 'x-qrator-ip-source' in h:
        _add('Qrator WAF / DDoS', 'qrator', 'Qrator header / Server', blocked=is_blocked, tier=1)

    if 'stormwall' in server or 'x-stormwall' in h or ('stormwall' in body_lower and is_blocked):
        _add('StormWall WAF / DDoS', 'stormwall', 'StormWall header / Server', blocked=is_blocked, tier=0 if is_blocked else 1)

    if 'nsfocus' in server or any('nsfocus' in k for k in h) or ('nsfocus' in body_lower and is_blocked):
        _add('NSFOCUS WAF', 'nsfocus', 'NSFOCUS WAF signature', blocked=is_blocked, tier=0 if is_blocked else 1)

    if any('sangfor' in k for k in h) or 'sangfor' in server or ('sangfor' in body_lower and is_blocked):
        _add('Sangfor WAF', 'sangfor', 'Sangfor WAF / NGAF signature', blocked=is_blocked, tier=0 if is_blocked else 1)

    if (
        any(k.startswith('x-nap-') for k in h)
        or ('nginx app protect' in body_lower and is_blocked)
        or ('the requested url was rejected' in body_lower and 'nginx' in server and 'bigip' not in server)
    ):
        nap_blk = is_blocked or 'rejected' in body_lower
        _add('NGINX App Protect WAF', 'f5', 'NGINX App Protect WAF signature', blocked=nap_blk, tier=0 if nap_blk else 1)

    if 'fly-request-id' in h or 'fly.io' in via or server.startswith('fly/'):
        _add('Fly.io Edge', 'fly', 'Fly.io Edge fly-request-id / Via', blocked=is_blocked, tier=2, is_cdn_only=True)

    if 'x-render-origin-server' in h:
        _add('Render Edge', 'render', 'Render x-render-origin-server header', blocked=is_blocked, tier=2, is_cdn_only=True)

    if 'x-railway-edge' in h or 'railway' in server:
        _add('Railway Edge', 'railway', 'Railway Edge header / Server', blocked=is_blocked, tier=2, is_cdn_only=True)

    # Secondary NEL/Report-To/Server-Timing passive leaks
    if 'akamai' in nel_blob or 'ak_p' in timing_blob:
        _add('Akamai App & API Protector', 'akamai', 'NEL/Server-Timing Akamai leak', blocked=is_blocked, tier=2, is_passive_hint=True)
    if 'fastly' in nel_blob or 'fastly' in timing_blob:
        _add('Fastly CDN', 'fastly', 'NEL/Server-Timing Fastly leak', blocked=is_blocked, tier=2, is_cdn_only=True, is_passive_hint=True)
    if 'cloudfront' in nel_blob or 'cloudfront' in timing_blob:
        _add('AWS WAF', 'aws', 'NEL/Server-Timing CloudFront leak', blocked=is_blocked, tier=2, is_cdn_only=True, is_passive_hint=True)

    tls_match = match_waf_from_tls(tls_info)
    if tls_match:
        _add(
            tls_match['waf_provider'],
            tls_match['badge_type'],
            tls_match['evidence'],
            blocked=False,
            tier=2 if tls_match.get('is_origin_ca') else 1,
            is_passive_hint=bool(tls_match.get('is_passive_hint')),
            is_origin_ca=bool(tls_match.get('is_origin_ca')),
            detected_via='tls_cert',
        )

    # 25. Regional & Enterprise Cloud WAFs (separate Alibaba CDN from Alibaba WAF)
    if 's-w-a-f' in h or 'eagleeye-traceid' in h or 'aliyun' in server:
        _add('Alibaba Cloud WAF', 'alibaba', 'Alibaba Cloud WAF / EagleEye / Aliyun header', blocked=is_blocked, tier=1)
    elif 'ali-swift-global-savetime' in h or 'x-alicdn-da-status' in h or 'alicdn' in server:
        _add('Alibaba Cloud CDN', 'alibaba', 'Alibaba Cloud CDN header', blocked=is_blocked, tier=2, is_cdn_only=True)

    if 'x-dau-tcdn' in h or 'x-tc-sec-status' in h or 'tencent' in server or 'tcdn' in server:
        _add('Tencent Cloud CDN', 'tencent', 'Tencent Cloud TCDN header / Server', blocked=is_blocked, tier=2, is_cdn_only=True)

    if 'hws-trace-id' in h or 'x-hws-trace-id' in h or 'huaweicloud' in server:
        _add('Huawei Cloud WAF', 'huawei', 'Huawei Cloud HWS trace header', blocked=is_blocked, tier=1)

    if 'ar-poweredby' in h or 'ar-request-id' in h or 'ar-sid' in h or 'arvancloud' in server or 'arvan' in via:
        _add('ArvanCloud CDN', 'arvancloud', 'ArvanCloud header', blocked=is_blocked, tier=2, is_cdn_only=True)

    if 'x-cp-appsec' in h or any(k.startswith('x-chkp') for k in h) or 'checkpoint' in server or 'chkp' in server:
        _add('Check Point CloudGuard WAF', 'checkpoint', 'Check Point / CloudGuard header or Server', blocked=is_blocked, tier=1)

    if any(k.startswith('x-pan-') or k.startswith('x-prisma-') for k in h) or 'paloalto' in server:
        _add('Palo Alto Prisma WAF', 'paloalto', 'Palo Alto / Prisma header', blocked=is_blocked, tier=1)

    if any(k.startswith('x-indusface') or k.startswith('x-apptrana') for k in h) or 'indusface' in server or 'apptrana' in server:
        _add('AppTrana WAF (Indusface)', 'apptrana', 'AppTrana / Indusface header or Server', blocked=is_blocked, tier=1)

    if any(k.startswith('x-wallarm') for k in h) or 'wallarm' in server:
        _add('Wallarm WAF', 'wallarm', 'Wallarm header or Server', blocked=is_blocked, tier=1)

    if 'helpag' in server or any('helpag' in k for k in h) or bool(_WORD_EAND_RE.search(server)):
        _add('Help AG / e& Managed WAF (UAE)', 'helpag', 'Help AG / e& Enterprise header', blocked=is_blocked, tier=1)

    if not matches:
        return None

    # Sort stably: active WAF blocks (tier 0) > WAF headers/cookies (tier 1) > CDN/passive/Origin-CA hints (tier 2)
    matches.sort(key=lambda m: (1 if m.get('is_origin_ca') else 0, m['tier']))
    primary = matches[0]
    layers = [m['waf_provider'] for m in matches]
    evidence_str = " | ".join(primary['evidences'])
    if len(layers) > 1:
        evidence_str = f"{evidence_str} | Stacked: {', '.join(layers[1:])}"

    return {
        'waf_provider': primary['waf_provider'],
        'badge_type': primary['badge_type'],
        'evidence': evidence_str,
        'is_blocked': any(m['is_blocked'] for m in matches),
        'layers': layers,
        'is_cdn_only': primary.get('is_cdn_only', False),
        'is_passive_hint': primary.get('is_passive_hint', False),
        'is_origin_ca': primary.get('is_origin_ca', False),
        'detected_via': primary.get('detected_via', 'http'),
    }


def classify_cname(cname_str: str) -> Optional[Dict[str, Any]]:
    """
    Strict DNS label & suffix matcher for CNAME CDN/WAF signatures (prevents substring spoofing).
    """
    cname_clean = (cname_str or "").strip().lower().rstrip('.')
    if not cname_clean:
        return None

    strict_res = GLOBAL_CORRELATION_ENGINE.classify_cname_strict(cname_clean)
    if strict_res:
        return strict_res

    for provider_name, badge_type, pattern in CNAME_WAF_SIGNATURES:
        pat = pattern.strip().lower().rstrip('.')
        if cname_clean == pat or cname_clean.endswith(f".{pat}"):
            return {
                "is_cdn": True,
                "waf_provider": provider_name,
                "is_origin": False,
                "badge_type": badge_type,
                "label": provider_name,
                "detected_via": "cname",
                "cname": cname_clean,
            }
    return None


# Lightweight Heuristic GeoIP Mapping (Major Cloud & Regional Subnets)
GEOIP_RANGES: List[Tuple[str, str, str, List[NetworkType]]] = [
    # United Arab Emirates / Dubai (AS8966, AS15802, AS204832, DEWA, etc.)
    ("United Arab Emirates", "AE", "🇦🇪", [
        ipaddress.ip_network("5.32.0.0/14"),
        ipaddress.ip_network("66.220.48.0/22"),
        ipaddress.ip_network("185.66.144.0/22"),
        ipaddress.ip_network("185.238.180.0/23"),
        ipaddress.ip_network("195.229.0.0/16"),
        ipaddress.ip_network("213.42.0.0/16"),
        ipaddress.ip_network("5.192.0.0/14"),
        ipaddress.ip_network("83.110.0.0/15"),
        ipaddress.ip_network("94.56.0.0/14"),
        ipaddress.ip_network("94.200.0.0/14"),
        ipaddress.ip_network("80.227.0.0/16"),
        ipaddress.ip_network("185.201.24.0/22"),
    ]),
    # Germany (Hetzner, Contabo)
    ("Germany", "DE", "🇩🇪", [
        ipaddress.ip_network("88.198.0.0/16"),
        ipaddress.ip_network("136.243.0.0/16"),
        ipaddress.ip_network("138.201.0.0/16"),
        ipaddress.ip_network("144.76.0.0/16"),
        ipaddress.ip_network("168.119.0.0/16"),
        ipaddress.ip_network("178.63.0.0/16"),
        ipaddress.ip_network("194.163.128.0/17"),
        ipaddress.ip_network("161.97.64.0/18"),
        ipaddress.ip_network("173.249.0.0/17"),
    ]),
    # France (OVH, Scaleway)
    ("France", "FR", "🇫🇷", [
        ipaddress.ip_network("51.15.0.0/16"),
        ipaddress.ip_network("51.158.0.0/15"),
        ipaddress.ip_network("62.210.0.0/16"),
        ipaddress.ip_network("163.172.0.0/16"),
        ipaddress.ip_network("212.47.224.0/19"),
        ipaddress.ip_network("51.254.0.0/15"),
        ipaddress.ip_network("54.36.0.0/15"),
        ipaddress.ip_network("147.135.0.0/16"),
    ]),
    # China (Alibaba, Tencent, Huawei) — specific subnets matching CLOUD_ORIGIN_RANGES
    ("China", "CN", "🇨🇳", [
        ipaddress.ip_network("47.92.0.0/14"),      # Alibaba China
        ipaddress.ip_network("47.96.0.0/11"),      # Alibaba China
        ipaddress.ip_network("39.96.0.0/13"),      # Alibaba China
        ipaddress.ip_network("39.104.0.0/14"),     # Alibaba China
        ipaddress.ip_network("101.132.0.0/14"),    # Alibaba China
        ipaddress.ip_network("106.14.0.0/15"),     # Alibaba Shanghai
        ipaddress.ip_network("120.24.0.0/14"),     # Alibaba Shenzhen
        ipaddress.ip_network("120.76.0.0/14"),     # Alibaba Hangzhou
        ipaddress.ip_network("121.40.0.0/13"),     # Alibaba Hangzhou
        ipaddress.ip_network("8.208.0.0/12"),      # Alibaba International
        ipaddress.ip_network("43.128.0.0/11"),     # Tencent
        ipaddress.ip_network("49.51.0.0/16"),      # Tencent
        ipaddress.ip_network("119.28.0.0/15"),     # Tencent
        ipaddress.ip_network("129.226.0.0/16"),    # Tencent
        ipaddress.ip_network("150.109.0.0/16"),    # Tencent
        ipaddress.ip_network("117.78.0.0/17"),     # Huawei
        ipaddress.ip_network("119.3.0.0/16"),      # Huawei
        ipaddress.ip_network("121.36.0.0/15"),     # Huawei
        ipaddress.ip_network("159.138.0.0/16"),    # Huawei
    ]),
    # Singapore
    ("Singapore", "SG", "🇸🇬", [
        ipaddress.ip_network("103.21.244.0/22"),
        ipaddress.ip_network("103.28.248.0/22"),
    ]),
    # United States / Global Anycast
    ("United States", "US", "🇺🇸", [
        ipaddress.ip_network("104.16.0.0/13"),
        ipaddress.ip_network("172.64.0.0/13"),
        ipaddress.ip_network("198.41.128.0/17"),
        ipaddress.ip_network("162.158.0.0/15"),
        ipaddress.ip_network("13.32.0.0/15"),
        ipaddress.ip_network("54.192.0.0/16"),
        ipaddress.ip_network("54.230.0.0/16"),
        ipaddress.ip_network("3.0.0.0/9"),
        ipaddress.ip_network("34.192.0.0/12"),
        ipaddress.ip_network("34.64.0.0/11"),
        ipaddress.ip_network("13.64.0.0/11"),
        ipaddress.ip_network("20.0.0.0/10"),
        ipaddress.ip_network("45.76.0.0/16"),
        ipaddress.ip_network("108.61.0.0/16"),
        ipaddress.ip_network("172.104.0.0/15"),
        ipaddress.ip_network("45.33.0.0/16"),
        ipaddress.ip_network("104.131.0.0/16"),
        ipaddress.ip_network("159.203.0.0/16"),
    ]),
]


@lru_cache(maxsize=2048)
def _geo_lookup(ip_clean: str) -> Tuple[str, str, str]:
    """Cached internal geo lookup. Returns (country_name, country_code, country_flag)."""
    try:
        ip_obj = ipaddress.ip_address(ip_clean)
        for country, code, flag, networks in GEOIP_RANGES:
            for net in networks:
                if ip_obj.version == net.version and ip_obj in net:
                    return (country, code, flag)
    except Exception:
        pass
    return ("Global", "GL", "🌐")


def get_ip_geo(ip_str: str) -> Dict[str, str]:
    """Resolves IP to country name, ISO code, and emoji flag."""
    ip_clean = (ip_str or "").strip()
    if not ip_clean:
        return {"country_name": "Unknown", "country_code": "", "country_flag": "🌐"}
    name, code, flag = _geo_lookup(ip_clean)
    return {"country_name": name, "country_code": code, "country_flag": flag}


def invalidate_cache() -> None:
    """Invalidates all cached IP, Geo, TLS, and ASN/RDAP entries."""
    _match_ip_range.cache_clear()
    _geo_lookup.cache_clear()
    with _TLS_CERT_LOCK:
        _TLS_CERT_CACHE.clear()
    GLOBAL_DATABASE.invalidate_cache()
    try:
        from enumerator.intelligence.asn_rdap import GLOBAL_ASN_RDAP
        GLOBAL_ASN_RDAP.invalidate_cache()
    except Exception:
        pass


@lru_cache(maxsize=4096)
def _match_ip_range(ip_clean: str) -> Tuple[str, bool, bool, str, str]:
    """Cached internal IP range matching. Returns (provider, is_cdn, is_origin, badge_type, label)."""
    try:
        ip_obj = ipaddress.ip_address(ip_clean)
    except ValueError:
        return ("Invalid IP", False, False, "unknown", "Invalid IP")

    # 1. Check dynamic intelligence database first
    db_match = GLOBAL_DATABASE.lookup_ip(ip_clean)
    if db_match:
        name, is_cdn, is_origin, badge, label, _ = db_match
        return (name, is_cdn, is_origin, badge, label)

    # 2. Check CDN / WAF Ranges (static fallback)
    for name, networks in CDN_WAF_RANGES:
        for net in networks:
            if ip_obj.version == net.version and ip_obj in net:
                return (name, True, False, _badge_type_for_provider(name), name)

    # 3. Check Cloud Hosting (Origin Candidates)
    for name, networks in CLOUD_ORIGIN_RANGES:
        for net in networks:
            if ip_obj.version == net.version and ip_obj in net:
                return (name, False, True, "origin", f"{name} (Direct Origin)")

    # 4. Unknown / Unclassified (Phase 15: Unknown must not equal Direct Origin)
    return ("Unknown", False, False, "unknown", "Unknown / Unclassified")


def classify_ip(ip_str: str, live_asn: Optional[bool] = None) -> Dict[str, Any]:
    """
    Analyzes an IPv4 or IPv6 string and determines whether it belongs to a
    CDN/WAF service or is a Direct Origin IP, enriched with GeoIP location.
    Results are cached internally for repeated lookups of the same IP.
    """
    ip_clean = (ip_str or "").strip()
    if not ip_clean:
        return {
            "ip": "", "is_cdn": False, "waf_provider": "Unknown",
            "is_origin": False, "badge_type": "unknown", "label": "Unresolved",
            "country_name": "Unknown", "country_code": "", "country_flag": "🌐"
        }

    try:
        ipaddress.ip_address(ip_clean)
    except ValueError:
        return {
            "ip": ip_clean, "is_cdn": False, "waf_provider": "Invalid IP",
            "is_origin": False, "badge_type": "unknown", "label": "Invalid IP",
            "country_name": "Unknown", "country_code": "", "country_flag": "🌐"
        }

    single_res = GLOBAL_CORRELATION_ENGINE.classify_single_ip(ip_clean, live_asn=live_asn)
    geo_name, geo_code, geo_flag = _geo_lookup(ip_clean)
    if geo_name == "Global" and single_res.country_code:
        geo_name, geo_code, geo_flag = (
            single_res.country_name,
            single_res.country_code,
            single_res.country_flag,
        )

    return {
        "ip": ip_clean,
        "is_cdn": single_res.is_cdn,
        "waf_provider": single_res.waf_provider,
        "is_origin": single_res.is_origin,
        "badge_type": single_res.badge_type,
        "label": single_res.label,
        "country_name": geo_name,
        "country_code": geo_code,
        "country_flag": geo_flag,
        "network_provider": single_res.network_provider,
        "service_provider": single_res.service_provider,
        "waf_confirmed": single_res.waf_confirmed,
        "confidence": single_res.confidence,
        "evidence": single_res.evidence.to_dict(),
        "status": single_res.status,
        "asn": single_res.asn,
        "asn_org": single_res.asn_org,
    }


def classify_ips(ip_list: List[str], cname: str = "", live_asn: Optional[bool] = None) -> Dict[str, Any]:
    """
    Classifies a list of IPs (and optional CNAME) for a subdomain and returns summary intel.
    Every resolved IP is independently classified (Phase 14).
    If a CNAME indicates a CDN/WAF provider, it takes precedence or augments the detection.
    """
    return GLOBAL_CORRELATION_ENGINE.classify_ips_multi(
        ip_list, cname_str=cname, get_geo_func=get_ip_geo, live_asn=live_asn
    )


def _clean_ip_token(token: str) -> str:
    """Strips URL schemes, userinfo, path/query/fragment, brackets, ports (on IPv4), and whitespace."""
    raw = (token or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    for sep in ("/", "?", "#"):
        if sep in raw:
            raw = raw.split(sep, 1)[0]
    if "@" in raw:
        raw = raw.rsplit("@", 1)[1]
    if raw.startswith("[") and "]" in raw:
        raw = raw[1:].split("]", 1)[0]
    elif raw.count(":") == 1 and "." in raw:
        raw = raw.split(":", 1)[0]
    return raw.strip()


def parse_ip_inputs(raw_ips: Any) -> Tuple[List[str], List[str]]:
    """Parses string or iterable IP inputs into deduplicated valid IPs and invalid tokens."""
    if isinstance(raw_ips, str):
        tokens = [t.strip() for t in re.split(r"[\r\n,\s]+", raw_ips) if t.strip()]
    elif isinstance(raw_ips, (list, tuple, set)):
        tokens = [str(t).strip() for t in raw_ips if str(t).strip()]
    else:
        return [], []

    valid: List[str] = []
    invalid: List[str] = []
    seen = set()
    for tok in tokens:
        cand = _clean_ip_token(tok)
        if not cand:
            continue
        try:
            normalized = str(ipaddress.ip_address(cand))
            if normalized not in seen:
                seen.add(normalized)
                valid.append(normalized)
        except ValueError:
            if tok not in invalid:
                invalid.append(tok)
    return valid, invalid


def extract_tls_cert_from_response(resp: Any) -> Optional[Dict[str, Any]]:
    """Extracts X.509 certificate metadata from an active streamed requests.Response with zero extra sockets."""
    if resp is None:
        return None
    try:
        from enumerator.tls_scraper import extract_cert_intel_from_der

        raw = getattr(resp, "raw", None)
        sock = getattr(getattr(raw, "_connection", None), "sock", None)
        if sock is None:
            sock = getattr(getattr(getattr(getattr(raw, "_fp", None), "fp", None), "raw", None), "_sock", None)
        if sock is not None and hasattr(sock, "getpeercert"):
            der = sock.getpeercert(binary_form=True)
            if isinstance(der, (bytes, bytearray)) and der:
                return extract_cert_intel_from_der(bytes(der))
    except Exception:
        pass
    return None


import threading

_TLS_CERT_CACHE: Dict[Tuple[str, str], Tuple[float, Dict[str, Any]]] = {}
_TLS_CERT_LOCK = threading.Lock()
_TLS_CERT_TTL_SECONDS = 600.0


def _read_bounded_chunk(resp, max_bytes: int = 32768) -> str:
    """Accumulates streamed response chunks up to max_bytes without dropping after chunk 1."""
    chunks: List[bytes] = []
    total = 0
    try:
        for chunk in resp.iter_content(8192):
            if not chunk:
                continue
            chunks.append(chunk)
            total += len(chunk)
            if total >= max_bytes:
                break
        return b"".join(chunks)[:max_bytes].decode("utf-8", errors="ignore")
    except Exception:
        if chunks:
            return b"".join(chunks)[:max_bytes].decode("utf-8", errors="ignore")
        raw = getattr(resp, "_content", None)
        if isinstance(raw, (bytes, bytearray)):
            return bytes(raw)[:max_bytes].decode("utf-8", errors="ignore")
        return ""


def _extract_ip_tls_sans(clean_ip: str, server_hostname: str = "", timeout: float = 2.5) -> List[str]:
    """Extracts X.509 SAN hostnames directly from an IP over port 443 and caches non-empty metadata with TTL."""
    import time as _t
    from enumerator.tls_scraper import inspect_host_tls_cert

    clean_host = (server_hostname or "").strip().lower().rstrip(".")
    cert = inspect_host_tls_cert(clean_ip, server_hostname=clean_host, port=443, timeout=timeout)
    if isinstance(cert, dict) and any(cert.get(k) for k in ("issuer_cn", "issuer_org", "subject_cn", "subject_org", "sans")):
        with _TLS_CERT_LOCK:
            now = _t.monotonic()
            if len(_TLS_CERT_CACHE) > 512:
                expired = [k for k, v in _TLS_CERT_CACHE.items() if now >= v[0]]
                for k in expired:
                    _TLS_CERT_CACHE.pop(k, None)
                if len(_TLS_CERT_CACHE) > 512:
                    _TLS_CERT_CACHE.clear()
            _TLS_CERT_CACHE[(clean_ip, clean_host)] = (now + _TLS_CERT_TTL_SECONDS, dict(cert))
    return list((cert or {}).get("sans") or [])[:50]


_WAF_TRIGGER_CANARY_PARAMS: Dict[str, str] = {
    "subzero_waf": "1' OR '1'='1",
    "xss": "<script>subzero_waf_check</script>",
}
_WAF_GENERIC_BLOCK_RE = re.compile(
    r"(?:access\s+denied|request\s+(?:was\s+)?blocked|forbidden|not\s+acceptable|"
    r"security\s+(?:policy|incident|firewall)|web\s+application\s+firewall|"
    r"blocked\s+by\s+(?:waf|security|firewall))",
    re.IGNORECASE,
)
# Strict authoritative NS suffixes confirming a DNS-proxy/WAF vendor
_NS_WAF_SUFFIXES: Tuple[Tuple[str, str], ...] = (
    ("ns.cloudflare.com", "Cloudflare WAF"),
    ("cloudflare.com", "Cloudflare WAF"),
    ("akam.net", "Akamai App & API Protector"),
    ("akamaiedge.net", "Akamai App & API Protector"),
    ("incapdns.net", "Imperva WAF"),
    ("impervadns.net", "Imperva WAF"),
    ("sucuridns.com", "Sucuri WAF"),
    ("arvancdn.com", "ArvanCloud CDN"),
    ("arvancloud.ir", "ArvanCloud CDN"),
    ("gcorelabs.net", "Gcore CDN / WAF"),
    ("eo-dns.com", "Tencent EdgeOne WAF"),
    ("ddos-guard.net", "DDoS-Guard"),
)
# Authoritative DNS-only hosting providers (reported separately, NOT WAF proof)
_NS_DNS_ONLY_MARKERS: Tuple[Tuple[str, str], ...] = (
    ("azure-dns.", "Microsoft Azure DNS"),
    ("awsdns-", "AWS Route 53"),
)
_KNOWN_MAIL_SAAS_SUFFIXES: Tuple[str, ...] = (
    "google.com", "googlemail.com", "outlook.com", "protection.outlook.com",
    "pphosted.com", "ppe-hosted.com", "mimecast.com", "secureserver.net",
    "zoho.com", "zoho.eu", "zoho.in", "messagelabs.com", "amazonses.com",
    "sendgrid.net", "mailgun.org", "yahoodns.net", "icloud.com", "fastmail.com",
    "barracudanetworks.com", "iphmx.com", "protonmail.ch", "yandex.net",
    "mxhichina.com", "emailsrvr.com", "ovh.net", "postmarkapp.com",
    "sparkpostmail.com", "mailjet.com", "brevo.com", "improvmx.com", "onmicrosoft.com",
)
_SPF_IP_TOKEN_RE = re.compile(r"\bip([46]):([^\s\"']+)", re.IGNORECASE)


def probe_waf_trigger_differential(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    baseline_status: int = 0,
    baseline_body: str = "",
    timeout: float = 3.0,
    allow_redirects: bool = False,
) -> Optional[Dict[str, Any]]:
    """
    Sends a single harmless differential canary query to uncover inline/header-stripped WAFs
    by comparing the response status/body against the baseline clean GET request.
    """
    import requests
    from enumerator.net_safety import is_safe_http_url

    if not is_safe_http_url(url):
        return None
    resp = None
    try:
        resp = requests.get(
            url,
            params=_WAF_TRIGGER_CANARY_PARAMS,
            headers=headers or {},
            timeout=timeout,
            verify=False,
            allow_redirects=False,  # Never follow redirects during differential WAF probe
            stream=True,
        )
        body = _read_bounded_chunk(resp, 32768)
        resp_headers = dict(resp.headers) if getattr(resp, "headers", None) else {}
        waf_match = detect_waf_from_http(resp_headers, body, resp.status_code)
        if waf_match and not waf_match.get("is_origin_ca"):
            waf_match["evidence"] = f"Trigger Probe (HTTP {resp.status_code}): {waf_match.get('evidence', '')}".strip()
            waf_match["trigger_status"] = resp.status_code
            return waf_match

        baseline_ok = (200 <= baseline_status < 400) or baseline_status == 404
        body_block_new = bool(_WAF_GENERIC_BLOCK_RE.search(body)) and not bool(_WAF_GENERIC_BLOCK_RE.search(baseline_body or ""))
        # Bare HTTP 429 alone is often plain API rate limiting; require block body evidence for 429/501
        strong_block = resp.status_code in (403, 406)
        soft_block = resp.status_code in (429, 501) and body_block_new
        if (baseline_ok and strong_block) or soft_block or (resp.status_code in (403, 406) and body_block_new):
            return {
                "waf_provider": "Inline / Generic WAF",
                "badge_type": "waf",
                "evidence": f"Differential Trigger Block (HTTP {baseline_status} -> HTTP {resp.status_code})",
                "is_blocked": True,
                "layers": ["Inline / Generic WAF"],
                "trigger_status": resp.status_code,
            }
    except Exception:
        pass
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass
    return None


def _probe_ip_http_and_tls(
    clean_ip: str,
    ip_version: int,
    host_header: str = "",
    timeout: float = 3.5,
    waf_trigger: bool = False,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any], List[str], Dict[str, Any]]:
    """Actively probes HTTPS/HTTP on an IP to detect header/body/TLS WAFs and cert SANs."""
    import random as _rand
    import time as _t
    import requests
    from enumerator.request_utils import random_user_agent

    url_host = f"[{clean_ip}]" if ip_version == 6 else clean_ip
    headers: Dict[str, str] = {
        "User-Agent": random_user_agent(),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    clean_vhost = (host_header or "").strip().lower().rstrip(".")
    if clean_vhost:
        headers["Host"] = clean_vhost

    tls_sans = _extract_ip_tls_sans(clean_ip, server_hostname=clean_vhost, timeout=min(timeout, 2.5))
    with _TLS_CERT_LOCK:
        cached_entry = _TLS_CERT_CACHE.get((clean_ip, clean_vhost))
        tls_cert = dict(cached_entry[1]) if (cached_entry and _t.monotonic() < cached_entry[0]) else {}
    if not tls_cert and tls_sans:
        tls_cert = {"sans": list(tls_sans)}

    http_meta: Dict[str, Any] = {
        "probed": True,
        "reachable": False,
        "status_code": 0,
        "proto": "",
        "server": "",
        "title": "",
        "waf_layers": [],
        "waf_trigger_tested": False,
        "trigger_status": 0,
        "error": "",
    }
    waf_info: Optional[Dict[str, Any]] = None

    for proto in ("https", "http"):
        resp = None
        target_url = f"{proto}://{url_host}"
        try:
            resp = requests.get(
                target_url,
                headers=headers,
                timeout=timeout,
                verify=False,
                allow_redirects=False,
                stream=True,
            )
            body = _read_bounded_chunk(resp, 32768)
            resp_headers = dict(resp.headers) if getattr(resp, "headers", None) else {}
            waf_info = detect_waf_from_http(resp_headers, body, resp.status_code, tls_info=tls_cert)
            if waf_trigger and (waf_info is None or waf_info.get("is_passive_hint") or waf_info.get("is_origin_ca")):
                _t.sleep(_rand.uniform(0.08, 0.22))
                http_meta["waf_trigger_tested"] = True
                trig_waf = probe_waf_trigger_differential(
                    target_url,
                    headers=headers,
                    baseline_status=resp.status_code,
                    baseline_body=body,
                    timeout=timeout,
                )
                if trig_waf:
                    http_meta["trigger_status"] = trig_waf.get("trigger_status", 0)
                    waf_info = trig_waf

            title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
            title_val = " ".join(title_m.group(1).split()).strip()[:90] if title_m else ""
            srv_val = (resp_headers.get("Server") or resp_headers.get("server") or "").strip()[:60]
            http_meta.update({
                "reachable": True,
                "status_code": resp.status_code,
                "proto": proto,
                "server": srv_val,
                "title": title_val,
                "waf_layers": waf_info.get("layers", []) if waf_info else [],
                "error": "",
            })
            break
        except Exception as exc:
            http_meta["error"] = type(exc).__name__
            continue
        finally:
            if resp is not None:
                try:
                    resp.close()
                except Exception:
                    pass

    if waf_info is None and any(tls_cert.get(k) for k in ("issuer_cn", "issuer_org", "subject_cn", "subject_org", "sans")):
        waf_info = detect_waf_from_http({}, "", 0, tls_info=tls_cert)
        if waf_info:
            http_meta["waf_layers"] = waf_info.get("layers", [])

    return waf_info, http_meta, tls_sans, tls_cert


def _build_ip_evidence_items(
    cls_res,
    http_probe: Dict[str, Any],
    ptr_host: str,
    shodan_hosts: List[str],
    tls_cert: Optional[Dict[str, Any]] = None,
    origin_ver: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Formats human-readable evidence tags from correlated CIDR, ASN, RDAP, TLS, HTTP, PTR, and Shodan signals."""
    items: List[str] = []
    ev = cls_res.evidence
    if ev.http_headers_match or ev.http_body_match:
        detail = ev.details.get("http_evidence") or cls_res.waf_provider
        items.append(f"HTTP WAF Signature: {detail}")
    if ev.cidr_match:
        cidr_prov = ev.details.get("cidr_provider") or cls_res.network_provider
        prov_meta = ev.details.get("provenance") or {}
        cidr_str = prov_meta.get("cidr") if isinstance(prov_meta, dict) else ""
        items.append(f"CIDR Range Match: {cidr_prov}" + (f" ({cidr_str})" if cidr_str else ""))
    if cls_res.asn:
        asn_desc = f"AS{cls_res.asn}" + (f" — {cls_res.asn_org}" if cls_res.asn_org else "")
        items.append(f"ASN Ownership: {asn_desc}")
    if cls_res.rdap_org:
        items.append(f"RDAP Org: {cls_res.rdap_org}")
    if isinstance(tls_cert, dict) and (tls_cert.get("issuer_org") or tls_cert.get("subject_cn")):
        cert_desc = " / ".join(x for x in (tls_cert.get("subject_cn"), tls_cert.get("issuer_org") or tls_cert.get("issuer_cn")) if x)
        if cert_desc:
            items.append(f"TLS Cert: {cert_desc}")
    if http_probe.get("reachable"):
        srv = http_probe.get("server") or "None"
        items.append(f"HTTP {http_probe['proto'].upper()} {http_probe['status_code']} (Server: {srv})")
    if isinstance(origin_ver, dict) and origin_ver.get("evidence"):
        prefix = "CONFIRMED WAF BYPASS" if origin_ver.get("is_confirmed_origin") else "Origin Probe"
        items.append(f"{prefix}: {origin_ver['evidence']}")
    if ptr_host:
        items.append(f"Reverse PTR: {ptr_host}")
    if shodan_hosts:
        items.append(f"Shodan InternetDB: {', '.join(shodan_hosts[:3])}")
    return items


def inspect_ip_waf(
    ip_str: str,
    *,
    active_probe: bool = True,
    waf_trigger: bool = False,
    verify_origin: bool = False,
    host_header: str = "",
    target_baseline: Optional[Dict[str, Any]] = None,
    include_passive_enrich: bool = True,
    live_asn: bool = True,
    timeout: float = 3.5,
) -> Dict[str, Any]:
    """
    Analyzes a single IPv4 or IPv6 address for WAF/CDN protection vs. Direct Origin status.
    Default mode runs Active HTTP/TLS verification plus passive CIDR/ASN/RDAP/PTR/Shodan correlation;
    set active_probe=False for 100% passive stealth (0 packets to target IP).
    """
    clean_ip = _clean_ip_token(ip_str)
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError:
        return {
            "ip": (ip_str or "").strip(),
            "valid": False,
            "verdict": "invalid",
            "verdict_label": "Invalid IP Address",
            "error": "Enter a valid IPv4 or IPv6 address.",
        }

    from enumerator.net_safety import is_public_global_ip, validate_strict_hostname

    normalized_ip = str(ip_obj)
    if not is_public_global_ip(ip_obj):
        return {
            "ip": normalized_ip,
            "version": ip_obj.version,
            "valid": True,
            "mode": "passive",
            "verdict": "private",
            "verdict_label": "🔒 Private / Reserved IP",
            "waf_provider": "None (Private/Local)",
            "network_provider": "Private / Reserved",
            "service_provider": "Local Network",
            "is_cdn": False,
            "is_origin": False,
            "is_confirmed_origin": False,
            "waf_confirmed": False,
            "badge_type": "unknown",
            "confidence": "high",
            "country_name": "Local / Private",
            "country_code": "LOCAL",
            "country_flag": "🔒",
            "asn": None,
            "asn_org": "",
            "rdap_org": "",
            "ptr_hostname": "",
            "shodan_hostnames": [],
            "tls_sans": [],
            "tls_cert": {},
            "http_probe": {"probed": False},
            "origin_verification": None,
            "evidence_items": ["RFC1918 / Loopback / Reserved non-routable range"],
            "evidence": {},
        }

    effective_active = bool(active_probe or waf_trigger or verify_origin)
    clean_vhost = validate_strict_hostname(host_header, allow_ip=False, allow_underscore=False) or ""
    http_waf_info: Optional[Dict[str, Any]] = None
    http_probe: Dict[str, Any] = {"probed": False}
    tls_sans: List[str] = []
    tls_cert: Dict[str, Any] = {}
    if effective_active:
        http_waf_info, http_probe, tls_sans, tls_cert = _probe_ip_http_and_tls(
            normalized_ip,
            ip_obj.version,
            host_header=clean_vhost,
            timeout=timeout,
            waf_trigger=bool(waf_trigger),
        )

    cls_res = GLOBAL_CORRELATION_ENGINE.classify_single_ip(
        normalized_ip,
        http_waf_info=http_waf_info,
        live_asn=live_asn,
        live_rdap=bool(include_passive_enrich and live_asn),
    )

    origin_ver: Optional[Dict[str, Any]] = None
    if verify_origin and clean_vhost and not cls_res.is_cdn:
        try:
            from enumerator.origin_verifier import get_target_baseline, verify_single_origin_ip

            baseline = target_baseline if target_baseline is not None else get_target_baseline(clean_vhost, timeout=timeout)
            origin_ver = verify_single_origin_ip(normalized_ip, clean_vhost, baseline=baseline, timeout=timeout)
        except Exception:
            origin_ver = None

    geo_name, geo_code, geo_flag = _geo_lookup(normalized_ip)
    if geo_name == "Global" and cls_res.country_code:
        geo_name, geo_code, geo_flag = cls_res.country_name, cls_res.country_code, cls_res.country_flag

    ptr_host = ""
    shodan_hosts: List[str] = []
    if include_passive_enrich:
        try:
            from enumerator.ptr_sweeper import lookup_ptr_single
            ptr_host = lookup_ptr_single(normalized_ip, timeout=min(timeout, 2.0)) or ""
        except Exception:
            ptr_host = ""
        try:
            from enumerator.shodan_free import query_shodan_ip
            raw_shodan = query_shodan_ip(normalized_ip, timeout=min(timeout, 3.0))
            if isinstance(raw_shodan, list):
                shodan_hosts = [h for h in raw_shodan if isinstance(h, str)][:15]
        except Exception:
            shodan_hosts = []

    is_confirmed_origin = bool(origin_ver and origin_ver.get("is_confirmed_origin"))
    if cls_res.is_cdn or cls_res.waf_confirmed:
        verdict = "waf_cdn"
        verdict_label = f"🛡️ {cls_res.waf_provider}"
    elif is_confirmed_origin:
        verdict = "origin_candidate"
        verdict_label = f"🔥 CONFIRMED WAF BYPASS ({cls_res.waf_provider})"
    elif cls_res.is_origin:
        verdict = "origin_candidate"
        verdict_label = f"🔥 Origin / Cloud ({cls_res.waf_provider})"
    else:
        verdict = "unknown"
        verdict_label = "⚪ Unclassified / ISP / Hosting"

    evidence_items = _build_ip_evidence_items(
        cls_res, http_probe, ptr_host, shodan_hosts, tls_cert=tls_cert, origin_ver=origin_ver
    )
    return {
        "ip": normalized_ip,
        "version": ip_obj.version,
        "valid": True,
        "mode": "active" if effective_active else "passive",
        "verdict": verdict,
        "verdict_label": verdict_label,
        "waf_provider": cls_res.waf_provider,
        "network_provider": cls_res.network_provider,
        "service_provider": cls_res.service_provider,
        "is_cdn": cls_res.is_cdn,
        "is_origin": bool(cls_res.is_origin or is_confirmed_origin),
        "is_confirmed_origin": is_confirmed_origin,
        "waf_confirmed": cls_res.waf_confirmed,
        "badge_type": "origin" if is_confirmed_origin else cls_res.badge_type,
        "label": cls_res.label,
        "confidence": "high" if is_confirmed_origin else cls_res.confidence,
        "country_name": geo_name,
        "country_code": geo_code,
        "country_flag": geo_flag,
        "asn": cls_res.asn,
        "asn_org": cls_res.asn_org,
        "rdap_org": cls_res.rdap_org,
        "ptr_hostname": ptr_host,
        "shodan_hostnames": shodan_hosts,
        "tls_sans": tls_sans,
        "tls_cert": tls_cert,
        "http_probe": http_probe,
        "origin_verification": origin_ver,
        "evidence_items": evidence_items,
        "evidence": cls_res.evidence.to_dict(),
    }


def inspect_ips_waf(
    ips_input: Any,
    *,
    active_probe: bool = True,
    waf_trigger: bool = False,
    verify_origin: bool = False,
    host_header: str = "",
    include_passive_enrich: bool = True,
    live_asn: bool = True,
    max_workers: Optional[int] = None,
    timeout: float = 3.5,
    max_items: int = 100,
) -> Dict[str, Any]:
    """Concurrently inspects one or more IPs for WAF/CDN vs. Direct Origin intelligence."""
    from concurrent.futures import ThreadPoolExecutor

    valid_ips, invalid_ips = parse_ip_inputs(ips_input)
    bounded_ips = valid_ips[:max_items]
    effective_active = bool(active_probe or waf_trigger or verify_origin)
    if not bounded_ips:
        return {
            "total_checked": 0,
            "waf_count": 0,
            "origin_count": 0,
            "confirmed_origin_count": 0,
            "unknown_count": 0,
            "private_count": 0,
            "mode": "active" if effective_active else "passive",
            "invalid_ips": invalid_ips,
            "results": [],
        }

    clean_vhost = validate_strict_hostname(host_header, allow_ip=False, allow_underscore=False) or "" if host_header else ""
    shared_baseline: Optional[Dict[str, Any]] = None
    if verify_origin and clean_vhost:
        try:
            from enumerator.origin_verifier import get_target_baseline
            shared_baseline = get_target_baseline(clean_vhost, timeout=timeout)
        except Exception:
            shared_baseline = None

    default_workers = 4 if effective_active else 10
    workers = max(1, min(int(max_workers or default_workers), len(bounded_ips)))
    ordered_results: List[Optional[Dict[str, Any]]] = [None] * len(bounded_ips)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(
                inspect_ip_waf,
                ip_val,
                active_probe=effective_active,
                waf_trigger=bool(waf_trigger),
                verify_origin=bool(verify_origin),
                host_header=clean_vhost,
                target_baseline=shared_baseline,
                include_passive_enrich=include_passive_enrich,
                live_asn=live_asn,
                timeout=timeout,
            ): idx
            for idx, ip_val in enumerate(bounded_ips)
        }
        for fut, idx in future_map.items():
            ordered_results[idx] = fut.result()

    results = [r for r in ordered_results if r is not None]
    return {
        "total_checked": len(results),
        "waf_count": sum(1 for r in results if r.get("verdict") == "waf_cdn"),
        "origin_count": sum(1 for r in results if r.get("verdict") == "origin_candidate"),
        "confirmed_origin_count": sum(1 for r in results if r.get("is_confirmed_origin")),
        "unknown_count": sum(1 for r in results if r.get("verdict") == "unknown"),
        "private_count": sum(1 for r in results if r.get("verdict") == "private"),
        "mode": "active" if effective_active else "passive",
        "invalid_ips": invalid_ips,
        "results": results,
    }


def _extract_spf_candidate_ips(spf_text: str) -> List[str]:
    """Extracts specific host/small-CIDR IP addresses from SPF TXT directives (ignores broad carrier blocks)."""
    from enumerator.net_safety import is_public_global_ip

    candidates: List[str] = []
    for _ver, raw_tok in _SPF_IP_TOKEN_RE.findall(spf_text or ""):
        token = raw_tok.strip()
        try:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                min_prefix = 29 if net.version == 4 else 124
                if net.prefixlen < min_prefix:
                    continue
                for host_ip in (net.hosts() if net.num_addresses > 2 else net):
                    if is_public_global_ip(host_ip) and str(host_ip) not in candidates:
                        candidates.append(str(host_ip))
                        if len(candidates) >= 16:
                            return candidates
            else:
                ip_obj = ipaddress.ip_address(token)
                if is_public_global_ip(ip_obj) and str(ip_obj) not in candidates:
                    candidates.append(str(ip_obj))
                    if len(candidates) >= 16:
                        return candidates
        except ValueError:
            continue
    return candidates[:16]


def analyze_domain_dns_waf_signals(
    apex_records: List[Dict[str, Any]],
    *,
    domain: str = "",
    resolve_mx: bool = True,
    live_asn: bool = True,
    specific_resolver: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Passively inspects domain NS, SPF (TXT), and MX records for DNS-proxy WAF indicators
    and potential non-WAF Origin IP leaks (zero packets sent to target web servers).
    """
    clean_domain = (domain or "").strip().lower().rstrip(".")
    nameservers: List[str] = []
    ns_waf_providers: List[str] = []
    ns_dns_providers: List[str] = []
    spf_records: List[str] = []
    mx_hosts: List[str] = []
    candidate_sources: List[Tuple[str, str]] = []

    for rec in apex_records or []:
        rtype = str(rec.get("type") or "").upper()
        val = str(rec.get("value") or "").strip()
        if not val:
            continue
        if rtype == "NS":
            ns_host = val.lower().rstrip(".")
            if ns_host not in nameservers:
                nameservers.append(ns_host)
            for suffix, prov_name in _NS_WAF_SUFFIXES:
                if (ns_host == suffix or ns_host.endswith(f".{suffix}")) and prov_name not in ns_waf_providers:
                    ns_waf_providers.append(prov_name)
            for marker, dns_name in _NS_DNS_ONLY_MARKERS:
                if marker in ns_host and dns_name not in ns_dns_providers:
                    ns_dns_providers.append(dns_name)
        elif rtype == "TXT" and "v=spf1" in val.lower():
            spf_records.append(val)
            for spf_ip in _extract_spf_candidate_ips(val):
                candidate_sources.append((spf_ip, "SPF ip4/ip6"))
        elif rtype == "MX":
            mx_host = val.lower().rstrip(".")
            if mx_host and mx_host != "." and mx_host not in mx_hosts:
                mx_hosts.append(mx_host)

    if resolve_mx and mx_hosts:
        try:
            from enumerator.dns_resolver import check_domain_multi_resolver

            for mx_host in mx_hosts[:5]:
                is_saas_mail = any(mx_host == suf or mx_host.endswith(f".{suf}") for suf in _KNOWN_MAIL_SAAS_SUFFIXES)
                if is_saas_mail:
                    continue
                dns_res = check_domain_multi_resolver(mx_host, specific_resolver=specific_resolver)
                for mx_ip in (dns_res.get("ips") or [])[:2]:
                    candidate_sources.append((mx_ip, f"MX ({mx_host})"))
        except Exception:
            pass

    from enumerator.net_safety import is_public_global_ip

    seen_ips = set()
    origin_leak_candidates: List[Dict[str, Any]] = []
    for cand_ip, src_label in candidate_sources:
        if cand_ip in seen_ips:
            continue
        seen_ips.add(cand_ip)
        if not is_public_global_ip(cand_ip):
            continue
        cls_res = GLOBAL_CORRELATION_ENGINE.classify_single_ip(cand_ip, live_asn=live_asn)
        if not cls_res.is_cdn:
            origin_leak_candidates.append({
                "ip": cand_ip,
                "source": src_label,
                "provider": cls_res.waf_provider,
                "is_origin": cls_res.is_origin,
                "confidence": cls_res.confidence,
                "asn": cls_res.asn,
                "asn_org": cls_res.asn_org,
                "country_name": cls_res.country_name,
                "country_flag": cls_res.country_flag,
            })

    evidence_items: List[str] = []
    if ns_waf_providers:
        evidence_items.append(f"Authoritative NS confirms DNS-proxy/WAF: {', '.join(ns_waf_providers)}")
    if ns_dns_providers:
        evidence_items.append(f"Authoritative DNS host (non-WAF signal): {', '.join(ns_dns_providers)}")
    if origin_leak_candidates:
        preview = ", ".join(f"{c['ip']} [{c['source']}]" for c in origin_leak_candidates[:3])
        evidence_items.append(f"Potential non-WAF Origin IP(s) in SPF/MX: {preview}")

    return {
        "domain": clean_domain,
        "nameservers": nameservers,
        "ns_waf_providers": ns_waf_providers,
        "ns_dns_providers": ns_dns_providers,
        "spf_records": spf_records,
        "mx_hosts": mx_hosts,
        "origin_leak_candidates": origin_leak_candidates,
        "evidence_items": evidence_items,
    }


def fetch_domain_dns_waf_intel(
    domain: str,
    *,
    timeout: float = 3.0,
    specific_resolver: Optional[str] = None,
    live_asn: bool = True,
) -> Dict[str, Any]:
    """Queries apex NS/MX/SPF DNS records and returns passive WAF & origin-leak signals."""
    from enumerator.shodan_exporter import fetch_domain_apex_records

    clean_domain = (domain or "").strip().lower().rstrip(".")
    records = fetch_domain_apex_records(clean_domain, timeout=timeout, specific_resolver=specific_resolver)
    report = analyze_domain_dns_waf_signals(
        records,
        domain=clean_domain,
        resolve_mx=True,
        live_asn=live_asn,
        specific_resolver=specific_resolver,
    )
    report["record_count"] = len(records)
    return report
