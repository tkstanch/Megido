import copy
import dataclasses
import os
import logging
from concurrent.futures import as_completed
from threading import Lock
from typing import List, Optional, Dict, Any
import threading
import django
from scanner.scan_plugins.scan_plugin_registry import get_scan_registry
from scanner.models import Vulnerability

try:
    from scanner.stealth_engine import StealthEngine
    _HAS_STEALTH = True
except ImportError:
    StealthEngine = None
    _HAS_STEALTH = False

logger = logging.getLogger(__name__)

class ScanEngine:
    SCAN_PROFILES = {
        'stealth': {
            'enable_stealth': True,
            'stealth_timing': 'normal',
            'max_workers': 3,
            'max_retries': 2,
            'description': 'Slow, paranoid timing, maximum evasion'
        },
        'balanced': {
            'enable_stealth': True,
            'stealth_timing': 'normal',
            'max_workers': 3,
            'max_retries': 2,
            'description': 'Moderate timing, standard payloads'
        },
        'aggressive': {
            'enable_stealth': False,
            'stealth_timing': 'normal',
            'max_workers': 3,
            'max_retries': 2,
            'description': 'No delays, maximum payloads'
        },
        'quick': {
            'enable_stealth': False,
            'stealth_timing': 'normal',
            'max_workers': 3,
            'max_retries': 2,
            'description': 'Fast, only high-severity checks'
        }
    }

    def __init__(self):
        self.registry = get_scan_registry()
        self.enable_stealth = False
        self.stealth_timing = 'normal'
        self._stealth_engine = None
        self.MAX_THREADS = 5

    def _inject_env_config(self, config: Dict[str, Any]) -> Dict[str, Any]:
        if 'max_retries' not in config:
            config['max_retries'] = 2
        if 'enable_stealth' not in config:
            config['enable_stealth'] = self.enable_stealth and _HAS_STEALTH
        if 'stealth_timing' not in config:
            config['stealth_timing'] = self.stealth_timing
        return config

    def _get_plugin(self, plugin_id: str) -> Optional[Any]:
        return self.registry.get_plugin(plugin_id)

    def _apply_plugin_config(self, plugin: Any, config: Dict[str, Any]) -> None:
        plugin.config = config

    def _run_plugin(self, plugin: Any, url: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings = []
        if plugin:
            findings = plugin.run_scan(url, config)
            logger.debug(f"Plugin {plugin.name} found {len(findings)} issue(s)")
        return findings

    def _post_scan_process(self, findings: List[Dict[str, Any]], config: Dict[str, Any]) -> None:
        # Placeholder for any post-scan processing
        pass

    def _save_findings_to_db(self, scan: 'Scan', findings: List[Any]) -> List['Vulnerability']:
        if not django.apps.apps.is_installed('scanner'):
            logger.warning("Django models not available, skipping database save")
            return []

        # Normalise to dicts
        normalised = []
        for finding in findings:
            if hasattr(finding, 'to_dict'):
                finding = finding.to_dict()
            elif not isinstance(finding, dict):
                finding = dataclasses.asdict(finding)
            normalised.append(finding)

        # Strongest copy first, so dedupe keeps verified/high-confidence
        def _strength(f):
            conf = f.get('confidence')
            if conf is None:
                conf = f.get('confidence_score') or 0
            return (bool(f.get('verified')), float(conf or 0))

        normalised.sort(key=_strength, reverse=True)

        try:
            from scanner.false_positive_filter import FalsePositiveFilter
            fp_filter = FalsePositiveFilter()
        except Exception as exc:
            logger.warning("FP filter unavailable, saving unfiltered: %s", exc)
            fp_filter = None

        vulnerabilities, seen, dropped = [], set(), 0
        for finding in normalised:
            vtype = (finding.get('vulnerability_type') or '').lower()
            url = finding.get('url') or ''
            parameter = finding.get('parameter') or ''
            confidence = finding.get('confidence')
            if confidence is None:
                confidence = finding.get('confidence_score')
            confidence = float(confidence) if confidence is not None else 0.5
            verified = bool(finding.get('verified'))

            # Informational observations are not vulnerabilities
            description = (finding.get('description') or '').lower()
            informational = (
                'waf detected', 'missing security.txt',
                'no /clientaccesspolicy.xml', 'no /crossdomain.xml',
                'server header exposes', 'exposed azure tenant',
                'exposed us phone number', 'payload blocked by waf',
                'not a confirmed',
            )
            if not verified and any(p in description for p in informational):
                dropped += 1
                logger.info("Dropped informational finding %s %s: %s", vtype, url, description[:80])
                continue

            # Dedupe: parameterised findings by type+path+parameter;
            # parameter-less ones also by description, so distinct
            # header/config issues on one URL are not collapsed.
            if parameter:
                dedupe_key = (vtype, url.split('?')[0], parameter)
            else:
                dedupe_key = (vtype, url, description[:80])
            if dedupe_key in seen:
                dropped += 1
                continue

            # False positive removal (verified findings are exempt)
            if fp_filter is not None and not verified:
                traffic = finding.get('http_traffic') or {}
                result = fp_filter.filter_finding({
                    'vuln_type': vtype,
                    'confidence': confidence,
                    'url': url,
                    'parameter': parameter,
                    'response_body': traffic.get('response_body', '') if isinstance(traffic, dict) else '',
                    'response_headers': traffic.get('response_headers', '') if isinstance(traffic, dict) else '',
                })
                if result.is_false_positive:
                    dropped += 1
                    logger.info(
                        "Dropped false positive %s %s (%s): %s",
                        vtype, url, parameter, result.reason,
                    )
                    continue

            seen.add(dedupe_key)
            vuln = Vulnerability.objects.create(
                scan=scan,
                vulnerability_type=finding.get('vulnerability_type'),
                severity=finding.get('severity'),
                url=url,
                parameter=finding.get('parameter'),
                description=finding.get('description'),
                evidence=finding.get('evidence'),
                remediation=finding.get('remediation'),
                confidence_score=confidence,
                verified=verified,
                false_positive_status='confirmed' if verified else 'not_reviewed',
                successful_payloads=finding.get('successful_payloads') or [],
                repeater_data=finding.get('repeater_requests') or finding.get('repeater_data') or [],
                http_traffic=finding.get('http_traffic') or {},
            )
            vulnerabilities.append(vuln)

        logger.info(
            "Saved %d vulnerability(ies) to database for scan %d (%d dropped as false positive/duplicate)",
            len(vulnerabilities), scan.id, dropped,
        )
        return vulnerabilities

    def _pre_scan_recon(self, url: str, config: Dict[str, Any]) -> Dict[str, Any]:
        # Placeholder for pre-scan recon logic
        return config

    def _list_available_plugins(self) -> List[Dict[str, Any]]:
        return self.registry.list_plugins()

    def _get_stealth_headers(self) -> Dict[str, str]:
        if not self._stealth_engine:
            self._stealth_engine = StealthEngine()
        return self._stealth_engine.get_randomized_headers()

    def _apply_stealth_session(self, config: Dict[str, Any]) -> None:
        if self.enable_stealth:
            config['stealth_headers'] = self._get_stealth_headers()
            config['enable_stealth'] = True

    def scan(self, url: str, config: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        config = self._inject_env_config(config or {})
        self._apply_stealth_session(config)
        all_findings = []
        for plugin in self.registry.get_all_plugins():
            findings = self._run_plugin(plugin, url, config)
            all_findings.extend(findings)
        return all_findings

    def scan_with_plugins(self, url: str, plugin_ids: List[str], config: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        config = self._inject_env_config(config or {})
        self._apply_stealth_session(config)
        all_findings = []
        for plugin_id in plugin_ids:
            plugin = self._get_plugin(plugin_id)
            if plugin:
                findings = self._run_plugin(plugin, url, config)
                all_findings.extend(findings)
            else:
                logger.warning(f"Plugin not found: {plugin_id}")
        return all_findings

    def scan_concurrent(self, url: str, config: Optional[Dict[str, Any]] = None, max_workers: int = 3) -> List[Dict[str, Any]]:
        import concurrent.futures
        import threading
        config = self._inject_env_config(config or {})
        self._apply_stealth_session(config)
        all_findings = []
        lock = threading.Lock()

        def _run_plugin(plugin: Any) -> None:
            thread_config = dict(config)
            self._apply_stealth_session(thread_config)
            findings = self._run_plugin(plugin, url, thread_config)
            with lock:
                all_findings.extend(findings)

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(_run_plugin, plugin): plugin for plugin in self.registry.get_all_plugins()}
            for future in concurrent.futures.as_completed(futures):
                plugin = futures[future]
                try:
                    future.result()
                except Exception as exc:
                    logger.error("Concurrent plugin %s raised: %s", plugin.name, exc)

        return all_findings

    def scan_with_profile(self, url: str, profile_name: str, extra_config: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        if profile_name not in self.SCAN_PROFILES:
            raise ValueError(
                f"Unknown scan profile '{profile_name}'. "
                f"Valid profiles: {list(self.SCAN_PROFILES)}"
            )
        profile = copy.deepcopy(self.SCAN_PROFILES[profile_name])
        config = extra_config.copy() if extra_config else {}
        max_workers = profile.pop('max_workers', 3)
        max_retries = profile.pop('max_retries', 2)
        self.enable_stealth = profile.pop('enable_stealth', False) and _HAS_STEALTH
        self.stealth_timing = profile.pop('stealth_timing', 'normal')
        if self.enable_stealth and self._stealth_engine is None:
            self._stealth_engine = StealthEngine()
        config.update(profile)
        config['max_retries'] = max_retries
        config = self._inject_env_config(config)
        self._apply_stealth_session(config)
        return self.scan_concurrent(url, config=config, max_workers=max_workers)

    def save_findings_to_db(self, scan: 'Scan', findings: List[Any]) -> List['Vulnerability']:
        if not django.apps.apps.is_installed('scanner'):
            logger.warning("Django models not available, skipping database save")
            return []
        return self._save_findings_to_db(scan, findings)

    def list_available_plugins(self) -> List[Dict[str, Any]]:
        return self.registry.list_plugins()

def get_scan_engine() -> ScanEngine:
    return ScanEngine()
