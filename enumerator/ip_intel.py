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
            ipaddress.ip_network("2600:1f00::/24", strict=False),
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
            # IPv4 - Comprehensive Akamai Edge Anycast networks
            # Covers 23.192.0.0/10 which includes 23.215.55.173 (nayaraenergy.com)
            ipaddress.ip_network("23.192.0.0/10"),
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
            ipaddress.ip_network("65.61.128.0/17"),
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
            ipaddress.ip_network("194.90.0.0/16"),
            ipaddress.ip_network("207.189.96.0/19"),
            ipaddress.ip_network("147.161.0.0/16"),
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
            ipaddress.ip_network("157.240.0.0/16"),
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
            ipaddress.ip_network("165.227.0.0/16"),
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
]

_SET_COOKIE_NAME_RE = re.compile(r"(?:^|[;,\n\r]\s*)([A-Za-z0-9_.-]+)=")
_F5_TS_COOKIE_RE = re.compile(r"^ts0[0-9a-f]{7,}(?:_\d+)?$")
_FASTLY_CACHE_NODE_RE = re.compile(r"\bcache-[a-z]{3}\d+")


def _extract_cookie_tokens(headers_lower: Dict[str, str]) -> set:
    """Extracts lowercase cookie names from Set-Cookie plus header keys for direct-key compatibility."""
    tokens = set(headers_lower.keys())
    set_cookie = headers_lower.get("set-cookie", "")
    if set_cookie:
        for match in _SET_COOKIE_NAME_RE.finditer(set_cookie.lower()):
            tokens.add(match.group(1))
    return tokens


def _badge_type_for_provider(name: str) -> str:
    """Maps provider name to its badge type using keyword matching."""
    n = name.lower()
    for keyword, badge in _BADGE_KEYWORDS:
        if keyword in n:
            return badge
    return "waf"


def detect_waf_from_http(headers: Optional[Dict[str, str]] = None, body: str = "", status_code: int = 0) -> Optional[Dict[str, Any]]:
    """
    Detects WAF / Cloud Security platforms from HTTP response headers, Set-Cookie tokens,
    status codes, and HTML challenge/block fingerprints (preserving multi-layer hits).
    """
    h = {k.lower(): str(v) for k, v in (headers or {}).items()}
    server = h.get('server', '').lower()
    via = h.get('via', '').lower()
    body_lower = (body or '').lower()
    cookies = _extract_cookie_tokens(h)
    is_blocked = (status_code in (403, 406, 429, 503))

    matches: List[Dict[str, Any]] = []
    by_provider: Dict[str, Dict[str, Any]] = {}

    def _add(provider: str, badge: str, evidence: str, blocked: bool = False, tier: int = 1) -> None:
        existing = by_provider.get(provider)
        if existing:
            if evidence and evidence not in existing['evidences']:
                existing['evidences'].append(evidence)
            existing['is_blocked'] = existing['is_blocked'] or blocked
            existing['tier'] = min(existing['tier'], tier)
            return
        entry = {
            'waf_provider': provider,
            'badge_type': badge,
            'evidences': [evidence] if evidence else [],
            'is_blocked': blocked,
            'tier': tier,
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

    # 2. Cloudflare WAF
    cf_hdrs = 'cf-ray' in h or 'cloudflare' in server or 'cf-cache-status' in h or 'cf-mitigated' in h or 'cf-chl-bypass' in h
    cf_cookies = any(c in ('__cf_bm', 'cf_clearance', '__cflb', 'cf_ob_info', 'cf_use_ob') for c in cookies)
    cf_challenge_body = (
        'attention required! | cloudflare' in body_lower
        or 'cf-browser-verification' in body_lower
        or 'cloudflare ray id' in body_lower
        or '_cf_chl_opt' in body_lower
        or 'challenges.cloudflare.com' in body_lower
        or ('just a moment...' in body_lower and 'cloudflare' in body_lower)
    )
    if cf_hdrs or cf_cookies or cf_challenge_body:
        cf_mitigated = 'cf-mitigated' in h
        ev = 'cf-mitigated header' if cf_mitigated else ('cf-ray / Server: cloudflare' if cf_hdrs else ('Cloudflare Bot/Clearance cookie' if cf_cookies else 'Cloudflare challenge page body'))
        cf_blocked = is_blocked or cf_mitigated or cf_challenge_body
        _add('Cloudflare WAF', 'cloudflare', ev, blocked=cf_blocked, tier=0 if (cf_mitigated or cf_challenge_body) else 1)

    # 3. AWS WAF / CloudFront
    aws_waf_action = h.get('x-amzn-waf-action', '').lower()
    aws_waf_hdrs = 'x-amzn-waf-action' in h or any(k.startswith('x-amz-waf-') for k in h)
    aws_waf_cookie = 'aws-waf-token' in cookies
    aws_waf_body = (
        'request blocked by aws waf' in body_lower
        or 'captcha.awswaf.com' in body_lower
        or 'awswafintegration' in body_lower
    )
    aws_cdn_sig = (
        'x-amz-cf-id' in h or 'x-amz-cf-pop' in h or 'awselb' in server or 'cloudfront' in server
        or 'cloudfront' in via or 'cloudfront' in h.get('x-cache', '').lower()
        or any(c in ('awsalb', 'awsalbcors', 'awselb') for c in cookies)
    )
    if aws_waf_hdrs or aws_waf_cookie or aws_waf_body or aws_cdn_sig:
        aws_tier = 0 if (aws_waf_hdrs or aws_waf_body) else (1 if aws_waf_cookie else 2)
        ev = 'AWS WAF challenge/block' if (aws_waf_hdrs or aws_waf_body) else ('aws-waf-token cookie' if aws_waf_cookie else 'x-amz-cf-id / AWS WAF header')
        aws_blocked = is_blocked or aws_waf_body or aws_waf_action in ('block', 'captcha', 'challenge')
        _add('AWS WAF', 'aws', ev, blocked=aws_blocked, tier=aws_tier)

    # 4. Microsoft Azure WAF / Front Door / Application Gateway
    az_hdrs = (
        'x-azure-ref' in h or 'x-ms-ref' in h or 'x-azure-fdid' in h
        or 'x-fd-int-roxy-correlationid' in h or 'x-azure-requestchain' in h
        or 'azure' in server or 'application-gateway' in server
    )
    az_cookies = any(c in ('applicationgatewayaffinity', 'applicationgatewayaffinitycors') for c in cookies)
    az_body = ('azure front door' in body_lower and is_blocked) or 'microsoft-azure-application-gateway' in body_lower
    if az_hdrs or az_cookies or az_body:
        _add('Microsoft Azure WAF', 'azure', 'x-azure-ref / Azure WAF header', blocked=is_blocked or 'azure front door' in body_lower, tier=1)

    # 5. Google Cloud Armor
    if ('google' in via and ('gse' in server or 'google frontend' in server or is_blocked)) or ('server' in h and ('gse' in server or 'google frontend' in server) and is_blocked):
        ev = 'Via: 1.1 google / GSE' if 'via' in h else 'Google Frontend 403 Security Policy'
        _add('Google Cloud Armor', 'google', ev, blocked=is_blocked or 'cloud armor' in body_lower, tier=1)
    elif 'cloud armor' in body_lower and is_blocked:
        _add('Google Cloud Armor', 'google', 'Google Cloud Armor block body', blocked=True, tier=0)

    # 6. F5 Distributed Cloud WAF / BIG-IP ASM
    f5_hdrs = (
        any(k.startswith('x-f5-') or k.startswith('x-shape-') for k in h)
        or 'x-wa-info' in h or 'bigip' in server or 'f5' in server
        or any('bigip' in v.lower() for v in h.values())
    )
    f5_cookies = any(
        c.startswith('bigipserver') or c.startswith('f5avr') or c == 'f5_cspm' or bool(_F5_TS_COOKIE_RE.match(c))
        for c in cookies
    )
    f5_body = 'the requested url was rejected' in body_lower and ('support id' in body_lower or is_blocked)
    if f5_hdrs or f5_cookies or f5_body:
        ev = 'F5 / BigIP header' if f5_hdrs else ('F5 BIG-IP / ASM Set-Cookie' if f5_cookies else 'F5 BIG-IP ASM block page')
        _add('F5 Distributed Cloud WAF', 'f5', ev, blocked=is_blocked or 'the requested url was rejected' in body_lower, tier=0 if f5_body else 1)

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
        dd_blocked = is_blocked or dd_body or h.get('x-datadome', '').lower() in ('protected', 'blocked') and is_blocked
        _add('DataDome WAF', 'datadome', 'DataDome header / cookie / captcha' if (dd_hdrs or dd_body) else 'datadome Set-Cookie', blocked=dd_blocked or dd_body, tier=0 if (dd_hdrs or dd_body) else 1)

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

    # 13. Wordfence WAF
    wf_hdr = 'x-wordfence-blocked' in h or 'wordfence' in server
    wf_body = 'generated by wordfence' in body_lower or ('your access to this site has been limited' in body_lower and 'wordfence' in body_lower)
    if wf_hdr or wf_body:
        _add('Wordfence WAF', 'wordfence', 'Wordfence block page / header', blocked=is_blocked or wf_body or 'x-wordfence-blocked' in h, tier=0)

    # 14. ModSecurity / OWASP CRS
    modsec_hdr = 'mod_security' in server or 'modsecurity' in server or 'mod_security' in h.get('x-powered-by', '').lower()
    modsec_body = ('mod_security' in body_lower or 'modsecurity' in body_lower) and is_blocked
    if modsec_hdr or modsec_body:
        _add('ModSecurity WAF', 'modsecurity', 'ModSecurity / OWASP CRS signature', blocked=is_blocked or modsec_body, tier=0)

    # 15. Reblaze WAF
    rbz_hdr = 'reblaze' in server or 'rbz-id' in h or any(k.startswith('x-rbz') for k in h)
    rbz_cookie = 'rbzid' in cookies or 'rbzsessionid' in cookies
    if rbz_hdr or rbz_cookie:
        _add('Reblaze WAF', 'reblaze', 'Reblaze header / rbzid cookie', blocked=is_blocked, tier=1)

    # 16. Barracuda CloudGen WAF
    if any(c in ('barra_counter_session', 'bni__barracuda_lb_cookie', 'bni_persistence') for c in cookies) or 'barracuda' in server:
        _add('Barracuda WAF', 'barracuda', 'Barracuda server / cookie header', blocked=is_blocked, tier=1)

    # 17. Citrix NetScaler AppFirewall
    if 'citrix_ns_id' in cookies or any(c.startswith('ns_af') or 'nsc_' in c for c in cookies) or 'netscaler' in server:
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
        _add('Fastly CDN', 'fastly', 'Fastly x-served-by / x-fastly-request-id', blocked=is_blocked, tier=2)

    # 22. Vercel Edge
    if 'x-vercel-id' in h or 'x-vercel-cache' in h or 'vercel' in server:
        _add('Vercel Edge', 'vercel', 'x-vercel-id / Vercel Edge header', blocked=is_blocked, tier=2)

    # 23. Netlify Edge
    if 'x-nf-request-id' in h or 'netlify' in server:
        _add('Netlify Edge', 'netlify', 'x-nf-request-id / Netlify Edge header', blocked=is_blocked, tier=2)

    # 24. BunnyCDN
    if ('cdn-requestid' in h and 'cdn-pullzone' in h) or 'bunnycdn' in server:
        _add('BunnyCDN', 'bunny', 'BunnyCDN header / Server', blocked=is_blocked, tier=2)

    # 25. Regional & Enterprise Cloud WAFs (Alibaba, Tencent, Huawei, ArvanCloud, UAE/Global)
    if 'eagleeye-traceid' in h or 'ali-swift-global-savetime' in h or 's-w-a-f' in h or 'x-alicdn-da-status' in h or 'alicdn' in server or 'aliyun' in server:
        _add('Alibaba Cloud WAF', 'alibaba', 'Alibaba Cloud / EagleEye / Aliyun header', blocked=is_blocked, tier=1)

    if 'x-dau-tcdn' in h or 'x-tc-sec-status' in h or 'tencent' in server or 'tcdn' in server:
        _add('Tencent Cloud CDN', 'tencent', 'Tencent Cloud TCDN header / Server', blocked=is_blocked, tier=1)

    if 'hws-trace-id' in h or 'x-hws-trace-id' in h or 'huaweicloud' in server:
        _add('Huawei Cloud WAF', 'huawei', 'Huawei Cloud HWS trace header', blocked=is_blocked, tier=1)

    if 'ar-poweredby' in h or 'ar-request-id' in h or 'ar-sid' in h or 'arvancloud' in server or ('arvan' in via):
        _add('ArvanCloud CDN', 'arvancloud', 'ArvanCloud header', blocked=is_blocked, tier=1)

    if 'x-cp-appsec' in h or any(k.startswith('x-chkp') for k in h) or 'checkpoint' in server or 'chkp' in server:
        _add('Check Point CloudGuard WAF', 'checkpoint', 'Check Point / CloudGuard header or Server', blocked=is_blocked, tier=1)

    if any(k.startswith('x-pan-') or k.startswith('x-prisma-') for k in h) or 'paloalto' in server:
        _add('Palo Alto Prisma WAF', 'paloalto', 'Palo Alto / Prisma header', blocked=is_blocked, tier=1)

    if any(k.startswith('x-indusface') or k.startswith('x-apptrana') for k in h) or 'indusface' in server or 'apptrana' in server:
        _add('AppTrana WAF (Indusface)', 'apptrana', 'AppTrana / Indusface header or Server', blocked=is_blocked, tier=1)

    if any(k.startswith('x-wallarm') for k in h) or 'wallarm' in server:
        _add('Wallarm WAF', 'wallarm', 'Wallarm header or Server', blocked=is_blocked, tier=1)

    if 'helpag' in server or any('helpag' in k for k in h) or 'eand' in server:
        _add('Help AG / e& Managed WAF (UAE)', 'helpag', 'Help AG / e& Enterprise header', blocked=is_blocked, tier=1)

    if not matches:
        return None

    # Sort stably by detection strength (tier 0 active block/mitigation > tier 1 WAF header/cookie > tier 2 CDN presence)
    matches.sort(key=lambda m: m['tier'])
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
    }


def classify_cname(cname_str: str) -> Optional[Dict[str, Any]]:
    """
    Checks if a canonical name (CNAME) points to a known CDN/WAF provider.
    Returns intelligence dict if matched, None otherwise.
    """
    cname_clean = (cname_str or "").strip().lower().rstrip('.')
    if not cname_clean:
        return None

    for provider_name, badge_type, pattern in CNAME_WAF_SIGNATURES:
        if cname_clean.endswith(f".{pattern}") or cname_clean == pattern or f".{pattern}" in cname_clean:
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
    """Invalidates all cached IP and Geo lookup entries across ip_intel and intelligence database."""
    _match_ip_range.cache_clear()
    _geo_lookup.cache_clear()
    GLOBAL_DATABASE.invalidate_cache()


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
