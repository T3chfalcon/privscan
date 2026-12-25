"""Detector interface and shared context."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import ClassVar, Iterator

from ..analysis import EvidenceIndex, Knowledge, TrackingAssessment, assess_tracking
from ..identity import IdentityResolver
from ..models import (
    ConsentAction,
    DocumentSnapshot,
    Finding,
    NetworkEvent,
    Phase,
    PhaseCapture,
    ScanCapture,
)

DEFAULT_REFERRER_POLICY = "strict-origin-when-cross-origin (browser default)"


@dataclass
class DetectorContext:
    capture: ScanCapture
    identity: IdentityResolver
    knowledge: Knowledge
    index: EvidenceIndex
    _assessments: dict[str, TrackingAssessment] = field(default_factory=dict)

    @classmethod
    def build(cls, capture: ScanCapture, identity: IdentityResolver, knowledge: Knowledge) -> "DetectorContext":
        return cls(capture, identity, knowledge, EvidenceIndex.build(capture, identity))

    def phase(self, phase: Phase) -> PhaseCapture | None:
        return self.capture.phase(phase)

    def events(self, *phases: Phase) -> Iterator[NetworkEvent]:
        wanted = phases or tuple(Phase)
        for p in wanted:
            pc = self.capture.phase(p)
            if pc:
                yield from pc.network

    def documents(self) -> Iterator[DocumentSnapshot]:
        for pc in self.capture.phases.values():
            yield from pc.documents

    def assess(self, ev: NetworkEvent) -> TrackingAssessment:
        cached = self._assessments.get(ev.id)
        if cached is None:
            cached = assess_tracking(ev, self.knowledge, self.index)
            self._assessments[ev.id] = cached
        return cached

    def consent_action(self) -> ConsentAction | None:
        pc = self.capture.phase(Phase.REJECT)
        return pc.consent if pc else None

    def referrer_policy_for(self, page_url: str) -> str:
        for doc in self.documents():
            if doc.url == page_url or doc.requested_url == page_url:
                if doc.meta_referrer:
                    return f"{doc.meta_referrer} (meta)"
                if doc.referrer_policy:
                    return f"{doc.referrer_policy} (header)"
                return DEFAULT_REFERRER_POLICY
        return DEFAULT_REFERRER_POLICY


class Detector(ABC):
    name: ClassVar[str]
    description: ClassVar[str]
    #: whether verifier may suppress this detector's findings via the benign allowlist
    allowlistable: ClassVar[bool] = False

    @abstractmethod
    def run(self, ctx: DetectorContext) -> list[Finding]:
        raise NotImplementedError
