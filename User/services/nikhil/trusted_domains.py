"""
Trusted Domain Service — Legitimate Domain Intelligence.
Provides supporting evidence only. Does NOT automatically classify URLs as Benign.
"""
import re
import math
import logging
from urllib.parse import urlparse
from collections import Counter

logger = logging.getLogger(__name__)


# Curated list of well-known legitimate domains with categories
# IMPORTANT: Presence here is SUPPORTING EVIDENCE, not a final classification.
TRUSTED_DOMAINS = {
    # Education
    "nptel.ac.in": {"category": "education", "org": "NPTEL/IIT", "verified": True},
    "onlinecourses.nptel.ac.in": {"category": "education", "org": "NPTEL", "verified": True},
    "swayam.gov.in": {"category": "education", "org": "SWAYAM/Govt India", "verified": True},
    "coursera.org": {"category": "education", "org": "Coursera", "verified": True},
    "edx.org": {"category": "education", "org": "edX", "verified": True},
    "khanacademy.org": {"category": "education", "org": "Khan Academy", "verified": True},
    "mit.edu": {"category": "university", "org": "MIT", "verified": True},
    "stanford.edu": {"category": "university", "org": "Stanford", "verified": True},
    "harvard.edu": {"category": "university", "org": "Harvard", "verified": True},

    # Government
    "gov.in": {"category": "government", "org": "Indian Government", "verified": True},
    "nic.in": {"category": "government", "org": "NIC India", "verified": True},
    "gov.uk": {"category": "government", "org": "UK Government", "verified": True},
    "usa.gov": {"category": "government", "org": "US Government", "verified": True},

    # Technology
    "google.com": {"category": "technology", "org": "Google", "verified": True},
    "microsoft.com": {"category": "technology", "org": "Microsoft", "verified": True},
    "apple.com": {"category": "technology", "org": "Apple", "verified": True},
    "mozilla.org": {"category": "technology", "org": "Mozilla", "verified": True},

    # Developer
    "github.com": {"category": "developer", "org": "GitHub", "verified": True},
    "gitlab.com": {"category": "developer", "org": "GitLab", "verified": True},
    "stackoverflow.com": {"category": "developer", "org": "Stack Overflow", "verified": True},
    "npmjs.com": {"category": "developer", "org": "npm", "verified": True},
    "pypi.org": {"category": "developer", "org": "PyPI", "verified": True},

    # Cloud
    "amazonaws.com": {"category": "cloud", "org": "AWS", "verified": True},
    "azure.com": {"category": "cloud", "org": "Microsoft Azure", "verified": True},
    "cloud.google.com": {"category": "cloud", "org": "Google Cloud", "verified": True},

    # Search
    "google.co.in": {"category": "search", "org": "Google India", "verified": True},
    "bing.com": {"category": "search", "org": "Bing", "verified": True},

    # AI / Chat
    "chatgpt.com": {"category": "technology", "org": "OpenAI", "verified": True},
    "openai.com": {"category": "technology", "org": "OpenAI", "verified": True},

    # Documentation
    "docs.python.org": {"category": "documentation", "org": "Python", "verified": True},
    "developer.mozilla.org": {"category": "documentation", "org": "MDN", "verified": True},
    "docs.djangoproject.com": {"category": "documentation", "org": "Django", "verified": True},

    # News
    "bbc.com": {"category": "news", "org": "BBC", "verified": True},
    "reuters.com": {"category": "news", "org": "Reuters", "verified": True},

    # Banking (examples)
    "sbi.co.in": {"category": "banking", "org": "SBI", "verified": True},
    "onlinesbi.sbi": {"category": "banking", "org": "SBI Online", "verified": True},

    # Commerce
    "amazon.in": {"category": "commerce", "org": "Amazon India", "verified": True},
    "amazon.com": {"category": "commerce", "org": "Amazon", "verified": True},
    "flipkart.com": {"category": "commerce", "org": "Flipkart", "verified": True},

    # Social
    "wikipedia.org": {"category": "education", "org": "Wikipedia", "verified": True},
    "linkedin.com": {"category": "technology", "org": "LinkedIn", "verified": True},
    "youtube.com": {"category": "technology", "org": "YouTube", "verified": True},
    "instagram.com": {"category": "social_media", "org": "Instagram", "verified": True},
    "www.instagram.com": {"category": "social_media", "org": "Instagram", "verified": True},
}

# Trusted TLDs that are harder to register (supporting evidence)
TRUSTED_TLDS = {
    ".edu", ".gov", ".mil", ".ac.in", ".edu.in", ".gov.in",
    ".ac.uk", ".gov.uk", ".edu.au", ".gov.au"
}

# Suspicious tokens commonly found in phishing/malware URLs
SUSPICIOUS_URL_TOKENS = {
    "login", "signin", "verify", "update", "secure", "account",
    "confirm", "banking", "password", "credential", "suspended",
    "alert", "unusual", "paypal", "wallet", "reward", "prize",
    "winner", "free-gift", "urgent", "limited-time", "click-here",
    "download-now", "install", "update-required"
}

# Frequently impersonated brands (static, offline list). A brand token in a
# *subdomain* of an unrelated registrable domain, or a near-miss spelling of one,
# is a classic phishing pattern (e.g. "signin.eby.de.<random>.civpro.co.za").
IMPERSONATED_BRANDS = frozenset({
    "paypal", "ebay", "apple", "icloud", "microsoft", "office365", "outlook", "hotmail",
    "google", "gmail", "amazon", "netflix", "facebook", "instagram", "whatsapp", "linkedin",
    "dropbox", "docusign", "adobe", "wellsfargo", "bankofamerica", "citibank", "hsbc",
    "barclays", "santander", "sbi", "onlinesbi", "hdfc", "icici", "axisbank", "paytm",
    "phonepe", "dhl", "fedex", "usps", "coinbase", "binance", "metamask", "blockchain",
    "yahoo", "twitter", "telegram", "spotify", "americanexpress", "amex", "mastercard",
    "flipkart", "github", "steamcommunity", "roblox", "booking", "airbnb", "irs", "hmrc",
})
# Brands long and distinctive enough for one-edit look-alike matching (ordinary
# words such as "apple", "live" or "steam" would produce false positives).
FUZZY_BRANDS = frozenset(b for b in IMPERSONATED_BRANDS
                         if len(b) >= 4 and b not in {"apple", "yahoo", "booking", "amex", "blockchain"})
# Account / sign-in words used as hostname labels by credential-phishing kits.
HOST_LOGIN_KEYWORDS = frozenset({
    "login", "signin", "sign-in", "logon", "log-in", "verify", "verification", "secure",
    "account", "accounts", "auth", "webscr", "update", "wallet", "banking", "recover", "unlock",
})
# Labels that look like a TLD; inside a subdomain they make the host read like
# another site ("paypal.com.evil.example").
TLD_LIKE_LABELS = frozenset({"com", "net", "org", "de", "co", "uk", "in", "us", "io", "fr", "es", "it",
                             "ru", "cn", "jp", "br", "au", "info", "biz", "gov", "edu"})

# Suspicious ports (not standard HTTP/HTTPS)
SUSPICIOUS_PORTS = {8080, 8443, 4443, 9090, 3000, 5000, 7777, 6666}


class TrustedDomainService:
    """
    Provides legitimate domain intelligence and URL feature extraction.
    Returns EVIDENCE — never a final classification.
    """

    @classmethod
    def lookup_domain(cls, url):
        """
        Look up domain in trusted domain intelligence.

        Returns:
            dict: {
                "is_known": bool,
                "domain": str,
                "registered_domain": str,
                "category": str or None,
                "organization": str or None,
                "verified": bool,
                "trusted_tld": bool,
                "evidence_type": "TRUSTED_DOMAIN"|"TRUSTED_TLD"|"UNKNOWN"
            }
        """
        try:
            from User.services.domain_normalization import _EXTRACTOR

            parsed = urlparse(url if url.startswith(('http://', 'https://')) else f"http://{url}")
            hostname = (parsed.hostname or "").lower()
            ext = _EXTRACTOR(hostname)
            registered_domain = f"{ext.domain}.{ext.suffix}".lower() if ext.suffix else hostname

            result = {
                "is_known": False,
                "domain": hostname,
                "registered_domain": registered_domain,
                "category": None,
                "organization": None,
                "verified": False,
                "trusted_tld": False,
                "evidence_type": "UNKNOWN"
            }

            # Check exact hostname match
            if hostname in TRUSTED_DOMAINS:
                info = TRUSTED_DOMAINS[hostname]
                result.update({
                    "is_known": True,
                    "category": info["category"],
                    "organization": info["org"],
                    "verified": info.get("verified", True),
                    "evidence_type": "TRUSTED_DOMAIN"
                })
                return result

            # Check registered domain match
            if registered_domain in TRUSTED_DOMAINS:
                info = TRUSTED_DOMAINS[registered_domain]
                result.update({
                    "is_known": True,
                    "category": info["category"],
                    "organization": info["org"],
                    "verified": info.get("verified", True),
                    "evidence_type": "TRUSTED_DOMAIN"
                })
                return result

            # Check if hostname is a subdomain of a trusted domain
            for trusted, info in TRUSTED_DOMAINS.items():
                if hostname.endswith(f".{trusted}"):
                    result.update({
                        "is_known": True,
                        "category": info["category"],
                        "organization": info["org"],
                        "verified": info.get("verified", True),
                        "evidence_type": "TRUSTED_DOMAIN"
                    })
                    return result

            # Check trusted TLDs
            suffix = f".{ext.suffix}" if ext.suffix else ""
            for ttld in TRUSTED_TLDS:
                if suffix.endswith(ttld) or hostname.endswith(ttld):
                    result["trusted_tld"] = True
                    result["evidence_type"] = "TRUSTED_TLD"
                    break

            return result

        except Exception as e:
            logger.warning(f"Domain lookup error: {e}")
            return {
                "is_known": False, "domain": "", "registered_domain": "",
                "category": None, "organization": None,
                "trusted_tld": False, "evidence_type": "ERROR"
            }

    @classmethod
    def extract_url_features(cls, url):
        """
        Extract deterministic URL/domain features for legitimacy assessment.

        Returns:
            dict of extracted features
        """
        try:
            parsed = urlparse(url if url.startswith(('http://', 'https://')) else f"http://{url}")
            hostname = parsed.hostname or ""
            path = parsed.path or ""
            query = parsed.query or ""
            fragment = parsed.fragment or ""

            # Basic length features
            url_length = len(url)
            hostname_length = len(hostname)

            # Subdomain depth
            parts = hostname.split(".")
            subdomain_depth = max(0, len(parts) - 2)

            # Path depth
            path_parts = [p for p in path.split("/") if p]
            path_depth = len(path_parts)

            # Query parameters
            query_count = len([q for q in query.split("&") if q and "=" in q]) if query else 0
            has_fragment = bool(fragment)

            # IP hostname detection
            is_ip = False
            try:
                import socket
                socket.inet_aton(hostname)
                is_ip = True
            except (socket.error, OSError):
                pass

            # Punycode detection (IDN)
            has_punycode = "xn--" in hostname.lower()

            # Unusual TLD indicators
            unusual_tlds = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club", ".work", ".buzz"}
            from User.services.domain_normalization import _EXTRACTOR
            ext = _EXTRACTOR(hostname)
            tld = f".{ext.suffix}" if ext.suffix else ""
            unusual_tld = tld.lower() in unusual_tlds

            # Entropy calculations
            hostname_entropy = cls._calculate_entropy(hostname)
            path_entropy = cls._calculate_entropy(path)

            # Character ratios
            digit_ratio = sum(c.isdigit() for c in hostname) / max(1, len(hostname))
            hyphen_ratio = hostname.count("-") / max(1, len(hostname))

            # Suspicious token detection
            url_lower = url.lower()
            found_suspicious_tokens = [t for t in SUSPICIOUS_URL_TOKENS if t in url_lower]

            # Credential-themed path indicators
            credential_paths = ["login", "signin", "auth", "verify", "account", "password", "banking"]
            path_lower = path.lower()
            credential_path = any(cp in path_lower for cp in credential_paths)

            # Port detection
            port = parsed.port
            suspicious_port = port in SUSPICIOUS_PORTS if port else False

            # Encoded characters
            encoded_chars = url.count("%")

            # Excessive separators
            excessive_hyphens = hostname.count("-") >= 3
            excessive_dots = hostname.count(".") >= 5

            # Registrable-domain-aware structure (public-suffix aware: "a.b.civpro.co.za"
            # has subdomain "a.b" and registrable domain "civpro.co.za").
            structure = cls.hostname_structure(hostname, ext) if not is_ip else {}
            if structure:
                subdomain_depth = structure["subdomain_label_count"]

            return {
                "url_length": url_length,
                "hostname_length": hostname_length,
                "subdomain_depth": subdomain_depth,
                "path_depth": path_depth,
                "query_count": query_count,
                "has_fragment": has_fragment,
                "is_ip_hostname": is_ip,
                "has_punycode": has_punycode,
                "unusual_tld": unusual_tld,
                "hostname_entropy": round(hostname_entropy, 3),
                "path_entropy": round(path_entropy, 3),
                "digit_ratio": round(digit_ratio, 3),
                "hyphen_ratio": round(hyphen_ratio, 3),
                "suspicious_tokens": found_suspicious_tokens,
                "suspicious_token_count": len(found_suspicious_tokens),
                "credential_path": credential_path,
                "suspicious_port": suspicious_port,
                "encoded_chars": encoded_chars,
                "excessive_hyphens": excessive_hyphens,
                "excessive_dots": excessive_dots,
                "tld": tld,
                "registered_domain": structure.get("registered_domain", hostname),
                "subdomain": structure.get("subdomain", ""),
                "excessive_subdomain_depth": structure.get("subdomain_label_count", 0) >= 3,
                "brand_in_subdomain": structure.get("brand_in_subdomain", []),
                "brand_in_registered_label": structure.get("brand_in_registered_label", []),
                "brand_lookalike": structure.get("brand_lookalike", []),
                "brand_impersonation": bool(structure.get("brand_in_subdomain")
                                            or structure.get("brand_in_registered_label")
                                            or structure.get("brand_lookalike")),
                "tld_in_subdomain": structure.get("tld_in_subdomain", []),
                "host_login_keywords": structure.get("host_login_keywords", []),
                "random_labels": structure.get("random_labels", []),
            }

        except Exception as e:
            logger.warning(f"URL feature extraction error: {e}")
            return {"error": str(e)}

    @staticmethod
    def _within_one_edit(a, b):
        """True when a and b differ by exactly one insertion, deletion or substitution."""
        if a == b or abs(len(a) - len(b)) > 1:
            return False
        if len(a) == len(b):
            return sum(x != y for x, y in zip(a, b)) == 1
        short, long_ = (a, b) if len(a) < len(b) else (b, a)
        for i in range(len(long_)):
            if long_[:i] + long_[i + 1:] == short:
                return True
        return False

    @staticmethod
    def _looks_random(label):
        """Machine-generated-looking label: long, letters only, few vowels or long consonant runs."""
        if len(label) < 10 or not label.isalpha():
            return False
        vowels = sum(c in "aeiou" for c in label)
        longest_run = run = 0
        for c in label:
            run = run + 1 if c not in "aeiouy" else 0
            longest_run = max(longest_run, run)
        return vowels / len(label) < 0.25 or longest_run >= 5

    @classmethod
    def hostname_structure(cls, hostname, ext=None):
        """Registrable-domain-aware hostname features used for impersonation checks."""
        from User.services.domain_normalization import _EXTRACTOR
        ext = ext or _EXTRACTOR(hostname)
        registered_label = (ext.domain or "").lower()
        registered_domain = f"{registered_label}.{ext.suffix}" if ext.suffix else hostname
        sub_labels = [l for l in (ext.subdomain or "").lower().split(".") if l]
        sub_tokens = [t for l in sub_labels for t in l.split("-") if t]
        reg_tokens = [t for t in registered_label.split("-") if t]
        own_brand = registered_label in IMPERSONATED_BRANDS or registered_domain in TRUSTED_DOMAINS

        brand_in_subdomain = sorted({t for t in sub_tokens if t in IMPERSONATED_BRANDS and t != registered_label})
        brand_in_registered_label = sorted({t for t in reg_tokens if t in IMPERSONATED_BRANDS}
                                           ) if not own_brand and len(reg_tokens) > 1 else []
        lookalike = set()
        # Subdomains of a brand's own (or a trusted) registrable domain are the
        # brand's own namespace (mail.google.com): no look-alike check there.
        for token in (set(sub_tokens) | set(reg_tokens)) if not own_brand else set():
            if token in IMPERSONATED_BRANDS or len(token) < 3:
                continue
            for brand in FUZZY_BRANDS:
                if cls._within_one_edit(token, brand):
                    lookalike.add(f"{token}~{brand}")
        return {
            "registered_domain": registered_domain,
            "subdomain": ".".join(sub_labels),
            "subdomain_label_count": len(sub_labels),
            "brand_in_subdomain": brand_in_subdomain,
            "brand_in_registered_label": brand_in_registered_label,
            "brand_lookalike": sorted(lookalike),
            "tld_in_subdomain": sorted({l for l in sub_labels if l in TLD_LIKE_LABELS}),
            "host_login_keywords": sorted({t for t in sub_tokens + reg_tokens if t in HOST_LOGIN_KEYWORDS}
                                          | {l for l in sub_labels if l in HOST_LOGIN_KEYWORDS}),
            "random_labels": sorted({l for l in sub_labels + [registered_label] if cls._looks_random(l)}),
        }

    @staticmethod
    def _calculate_entropy(text):
        """Calculate Shannon entropy of a string."""
        if not text:
            return 0.0
        freq = Counter(text)
        length = len(text)
        return -sum((count / length) * math.log2(count / length) for count in freq.values())
