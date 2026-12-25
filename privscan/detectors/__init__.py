"""Modular privacy detectors."""

from .base import Detector, DetectorContext
from .canary_leak import CanaryLeakDetector
from .consent_bypass import ConsentBypassDetector, compute_consent_diff
from .dark_pattern_scorer import DarkPatternScorer
from .fingerprinting_intent import FingerprintingIntentDetector
from .header_hardening import HeaderHardeningDetector
from .pii_in_transit import PiiInTransitDetector
from .pre_consent_exfil import PreConsentExfilDetector
from .privacy_signals import PrivacySignalsDetector
from .referer_leak import RefererLeakDetector
from .response_overfetch import ResponseOverfetchDetector
from .service_worker_audit import ServiceWorkerAuditDetector
from .session_replay_detector import SessionReplayDetector
from .storage_hygiene import StorageHygieneDetector
from .third_party_chain import ThirdPartyChainDetector

ALL_DETECTORS: tuple[type[Detector], ...] = (
    PreConsentExfilDetector,
    PiiInTransitDetector,
    RefererLeakDetector,
    StorageHygieneDetector,
    FingerprintingIntentDetector,
    ResponseOverfetchDetector,
    ConsentBypassDetector,
    CanaryLeakDetector,
    PrivacySignalsDetector,
    SessionReplayDetector,
    ThirdPartyChainDetector,
    DarkPatternScorer,
    HeaderHardeningDetector,
    ServiceWorkerAuditDetector,
)
CONSENT_DETECTORS: tuple[type[Detector], ...] = (
    PreConsentExfilDetector, ConsentBypassDetector, PrivacySignalsDetector, DarkPatternScorer,
)
ALLOWLISTABLE = frozenset(d.name for d in ALL_DETECTORS if d.allowlistable)

__all__ = [
    "ALL_DETECTORS", "ALLOWLISTABLE", "CONSENT_DETECTORS", "Detector", "DetectorContext", "compute_consent_diff",
]
