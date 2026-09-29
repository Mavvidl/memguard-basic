#!/usr/bin/env python3
import argparse
import hashlib
import json
import re
from dataclasses import dataclass, asdict
from ipaddress import ip_address
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlparse


@dataclass
# FR: Structure représentant une menace détectée
# EN: Structure representing a detected threat
class Threat:
    category: str
    # EN: category of the threat (e.g., 'phishing', 'malware')
    severity: str
    # EN: severity level (e.g., 'low', 'medium', 'high', 'critical')
    description: str
    # EN: human-readable description of the threat
    matched_pattern: Optional[str] = None
    # EN: the regex or pattern that matched, if any


@dataclass
# FR: Résultat de l'analyse retourné par l'outil
# EN: Analysis result returned by the tool
class AnalysisResult:
    risk_score: float
    # EN: normalized risk score between 0.0 and 1.0
    threat_level: str
    # EN: textual threat level (SAFE/LOW/MEDIUM/HIGH/CRITICAL)
    threats: List[Threat]
    # EN: list of individual threat records
    content_hash: str
    # EN: SHA-256 hash of analyzed content
    analysis_time_us: int
    # EN: analysis time in microseconds (approximate)


class SecurityAnalyzer:
    # FR: Analyseur principal ; contient les patterns et la logique
    # EN: Main analyzer; holds detection patterns and analysis logic
    def __init__(self):
        self.enable_url_analysis = True
        self.enable_content_analysis = True
        self.enable_script_detection = True
        self.enable_crypto_checks = False
        self.custom_blocklist: List[str] = []

        self.phishing_patterns = [
            re.compile(r"(?i)login|signin|account|password|credential|verify|secure|banking"),
            re.compile(r"(?i)update.*(?:account|payment|billing)"),
            re.compile(r"(?i)(?:free|win|prize|lottery|lucky).*\$.+"),
            re.compile(r"(?i)(?:paypal|amazon|apple|google|microsoft|facebook).*(?:login|verify|confirm)"),
        ]

        self.malware_url_patterns = [
            re.compile(r"(?i)\.(?:exe|dll|scr|bat|ps1|vbs|jar|apk|msi)\.(?:com|net|org|xyz|top|gq|ml|tk)"),
            re.compile(r"(?i)(?:download|get|file|dl).*(?:\.exe|\.zip|\.rar)"),
            re.compile(r"(?i)(?:redirect|goto|out|track|click)\?.*(?:url|to|link|r)=http"),
            re.compile(r"(?i)\d{1,3}(?:\.\d{1,3}){3}:\d{4,}"),
        ]

        self.suspicious_script_patterns = [
            re.compile(r"(?i)eval\s*\(\s*(?:typeof|constructor|prototype)"),
            re.compile(r"(?i)document\.write\s*\(\s*(?:atob|fromCharCode)"),
            re.compile(r"(?i)(?:base64|btoa|atob).*(?:eval|Function|setTimeout)"),
            re.compile(r"(?i)(?:document\.cookie|navigator|screen|location)\s*="),
            re.compile(r"(?i)(?:String\.fromCharCode|\\x[0-9a-f]{2}){10,}"),
            re.compile(r"(?i)new\s+Function\s*\(.*['\"].*['\"]\s*\)"),
            re.compile(r"(?i)(?:onerror|onload|onmouseover)\s*=\s*(?:eval|Function)"),
        ]

        self.crypto_stealer_patterns = [
            re.compile(r"(?i)(?:bitcoin|btc|eth|ethereum|wallet|metamask|phantom|keplr)"),
            re.compile(r"(?i)(?:mnemonic|seed.?phrase|private.?key|keystore)"),
            re.compile(r"(?i)(?:connect|import).*(?:wallet|account)"),
        ]

        self.known_threat_domains = {
            "malware-site.xyz",
            "phishing-login.tk",
            "steal-info.gq",
            "fake-bank.ml",
            "crypto-scam.top",
            "ransomware.cf",
        }

        assert isinstance(self.custom_blocklist, list)
        assert all(isinstance(pattern, re.Pattern) for pattern in self.phishing_patterns)

    def _hash(self, text: str) -> str:
        # FR: Calcule un hash SHA-256 pour l'identification du contenu
        # EN: Compute SHA-256 hash for content fingerprinting
        assert isinstance(text, str)
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        assert len(digest) == 64
        return digest

    def _threat_level(self, score: float) -> str:
        # FR: Convertit un score numérique en niveau textuel
        # EN: Convert numeric score into textual threat level
        assert 0.0 <= score <= 1.0
        if score >= 0.7:
            level = "CRITICAL"
        elif score >= 0.4:
            level = "HIGH"
        elif score >= 0.2:
            level = "MEDIUM"
        elif score >= 0.05:
            level = "LOW"
        else:
            level = "SAFE"
        assert level in {"SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
        return level

    def _make_threat(self, category: str, severity: str, description: str, matched_pattern: Optional[str] = None) -> Threat:
        # FR: Fabricant d'objet Threat pour homogénéiser la création
        # EN: Helper to construct a Threat object consistently
        assert category and severity and description
        threat = Threat(category=category, severity=severity, description=description, matched_pattern=matched_pattern)
        assert threat.matched_pattern is None or isinstance(threat.matched_pattern, str)
        return threat

    def _detect_url_host_access(self, host: str) -> Tuple[List[Threat], float]:
        assert isinstance(host, str)
        threats: List[Threat] = []
        risk_score = 0.0

        if host.count(".") > 3:
            threats.append(self._make_threat(
                "suspicious_domain",
                "low",
                "Nombre anormal de sous-domaines",
                host,
            ))
            risk_score += 0.1

        if any(short in host for short in ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "shorturl.at"]):
            threats.append(self._make_threat(
                "url_shortener",
                "medium",
                "Utilisation d'un service de raccourcissement d'URL",
                host,
            ))
            risk_score += 0.25

        if host:
            try:
                ip_address(host)
                threats.append(self._make_threat(
                    "ip_address",
                    "low",
                    f"Accès direct à une adresse IP : {host}",
                    host,
                ))
                risk_score += 0.15
            except ValueError:
                pass

        assert all(isinstance(threat, Threat) for threat in threats)
        return threats, risk_score

    def _detect_url_reputation(self, host: str, scheme: str) -> Tuple[List[Threat], float]:
        assert isinstance(host, str) and isinstance(scheme, str)
        threats: List[Threat] = []
        risk_score = 0.0

        if any(domain.lower() == host.lower() for domain in self.custom_blocklist):
            threats.append(self._make_threat(
                "blacklist",
                "critical",
                f"Domaine ajouté à la liste noire : {host}",
                host,
            ))
            risk_score += 0.9

        if scheme not in {"https", "wss"}:
            threats.append(self._make_threat(
                "connection",
                "medium",
                "Connexion non chiffrée (HTTP au lieu de HTTPS)",
                scheme,
            ))
            risk_score += 0.15

        if host in self.known_threat_domains:
            threats.append(self._make_threat(
                "blacklist",
                "critical",
                f"Domaine présent dans la liste noire : {host}",
                host,
            ))
            risk_score += 0.8

        assert all(isinstance(threat, Threat) for threat in threats)
        return threats, risk_score

    def _detect_url_signatures(self, full: str) -> Tuple[List[Threat], float]:
        assert isinstance(full, str)
        threats: List[Threat] = []
        risk_score = 0.0

        for pattern in self.malware_url_patterns:
            match = pattern.search(full)
            if match:
                threats.append(self._make_threat(
                    "malware_url",
                    "high",
                    "Pattern d'URL malveillante détecté",
                    match.group(0),
                ))
                risk_score += 0.5

        for pattern in self.phishing_patterns:
            match = pattern.search(full)
            if match:
                threats.append(self._make_threat(
                    "phishing",
                    "high",
                    "Tentative de phishing détectée",
                    match.group(0),
                ))
                risk_score += 0.4

        assert all(isinstance(threat, Threat) for threat in threats)
        return threats, risk_score

    def analyze_url(self, url_str: str) -> AnalysisResult:
        # FR: Analyse les caractéristiques d'une URL (hôte, schéma, patterns)
        # EN: Analyze a URL's characteristics (host, scheme, patterns)
        threats: List[Threat] = []
        risk_score = 0.0
        if self.enable_url_analysis:
            parsed = urlparse(url_str)
            host = parsed.hostname or ""
            # Les signaux de réputation et les signatures d'URL restent indépendants.
            reputation_threats, reputation_score = self._detect_url_reputation(host, parsed.scheme)
            signature_threats, signature_score = self._detect_url_signatures(parsed.geturl())
            access_threats, access_score = self._detect_url_host_access(host)
            threats.extend(reputation_threats)
            threats.extend(signature_threats)
            threats.extend(access_threats)
            risk_score = min(max(reputation_score + signature_score + access_score, 0.0), 1.0)

        result = AnalysisResult(
            risk_score=risk_score,
            threat_level=self._threat_level(risk_score),
            threats=threats,
            content_hash=self._hash(url_str),
            analysis_time_us=0,
        )
        assert 0.0 <= result.risk_score <= 1.0
        assert result.threat_level == self._threat_level(result.risk_score)
        return result

    def _detect_content_signatures(self, content: str) -> Tuple[List[Threat], float]:
        assert isinstance(content, str)
        threats: List[Threat] = []
        risk_score = 0.0

        if self.enable_script_detection:
            for pattern in self.suspicious_script_patterns:
                match = pattern.search(content)
                if match:
                    threats.append(self._make_threat(
                        "suspicious_script",
                        "high",
                        "Pattern de script JavaScript suspect détecté",
                        match.group(0),
                    ))
                    risk_score += 0.35

        if self.enable_crypto_checks:
            for pattern in self.crypto_stealer_patterns:
                match = pattern.search(content)
                if match:
                    threats.append(self._make_threat(
                        "crypto_stealer",
                        "high",
                        "Pattern de vol de cryptomonnaie détecté",
                        match.group(0),
                    ))
                    risk_score += 0.45

        assert all(isinstance(threat, Threat) for threat in threats)
        return threats, risk_score

    def _detect_content_structure(self, content: str) -> Tuple[List[Threat], float]:
        assert isinstance(content, str)
        threats: List[Threat] = []
        risk_score = 0.0

        data_uri_count = len(re.findall(r"(?i)data:", content))
        if data_uri_count > 5:
            threats.append(self._make_threat(
                "data_uri_abuse",
                "medium",
                f"Nombre anormal de data URIs ({data_uri_count})",
                None,
            ))
            risk_score += 0.2

        iframe_count = len(re.findall(r"(?i)<iframe", content))
        if iframe_count > 3:
            threats.append(self._make_threat(
                "hidden_iframes",
                "medium",
                f"Nombre anormal d'iframes ({iframe_count})",
                None,
            ))
            risk_score += 0.25

        redirect_patterns = [
            r"window\.location\s*=",
            r"document\.location\s*=",
            r"location\.href\s*=",
            r"location\.replace\(",
        ]
        for pattern in redirect_patterns:
            if re.search(pattern, content):
                threats.append(self._make_threat(
                    "redirect",
                    "low",
                    "Redirection JavaScript détectée",
                    pattern,
                ))
                risk_score += 0.1
                break

        assert all(isinstance(threat, Threat) for threat in threats)
        return threats, risk_score

    def analyze_content(self, content: str) -> AnalysisResult:
        # FR: Analyse le contenu complet d'une page (scripts, iframes, data URIs)
        # EN: Analyze page content (scripts, iframes, data URIs)
        threats: List[Threat] = []
        risk_score = 0.0
        if self.enable_content_analysis:
            # Les signatures recherchent le code actif; la structure compte les abus d'intégration.
            signature_threats, signature_score = self._detect_content_signatures(content)
            structure_threats, structure_score = self._detect_content_structure(content)
            threats.extend(signature_threats)
            threats.extend(structure_threats)
            risk_score = min(max(signature_score + structure_score, 0.0), 1.0)

        result = AnalysisResult(
            risk_score=risk_score,
            threat_level=self._threat_level(risk_score),
            threats=threats,
            content_hash=self._hash(content),
            analysis_time_us=0,
        )
        assert 0.0 <= result.risk_score <= 1.0
        assert result.threat_level == self._threat_level(result.risk_score)
        return result


def main() -> None:
    # FR: Point d'entrée CLI pour utiliser l'analyseur en prototype
    # EN: CLI entry point to run the analyzer prototype
    parser = argparse.ArgumentParser(description="Prototype SecureWeb Analyzer en Python")
    parser.add_argument("--url", help="URL à analyser")
    parser.add_argument("--content", help="Contenu texte à analyser")
    parser.add_argument("--content-file", help="Fichier contenant le contenu à analyser")
    parser.add_argument("--enable-crypto", action="store_true", help="Activer la détection de contenu crypto")
    parser.add_argument("--blocklist", nargs="*", default=[], help="Liste de domaines personnalisés à bloquer")
    parser.add_argument("--json", action="store_true", help="Afficher le résultat au format JSON")
    args = parser.parse_args()

    analyzer = SecurityAnalyzer()
    analyzer.enable_crypto_checks = args.enable_crypto
    analyzer.custom_blocklist = args.blocklist

    if args.url:
        result = analyzer.analyze_url(args.url)
    elif args.content_file:
        content = Path(args.content_file).read_text(encoding="utf-8")
        result = analyzer.analyze_content(content)
    elif args.content:
        result = analyzer.analyze_content(args.content)
    else:
        parser.print_help()
        return

    assert isinstance(result, AnalysisResult)
    assert 0.0 <= result.risk_score <= 1.0

    if args.json:
        print(json.dumps(asdict(result), ensure_ascii=False, indent=2))
    else:
        print(f"Threat level: {result.threat_level}")
        print(f"Risk score: {result.risk_score:.2f}")
        print(f"Threats: {len(result.threats)}")
        for threat in result.threats:
            print(f"- [{threat.severity}] {threat.description} ({threat.matched_pattern})")


if __name__ == "__main__":
    main()
