"""ztaf-evidence: the Zero-TAF evidence-plane reference.

Reference only. Normative decision-record and AVA semantics live in ztaf-spec;
the evidence-store and AVA-registry profiles are documented in docs/.
"""

from .assessments import AssessmentError, AssessmentRegistry, ava_content_hash
from .reassessment import ReassessmentSignalError, ReassessmentSignalLedger
from .provenance import (\n    IssuerTrustStore, ProvenanceError, TrustConfigurationLedger, verify_attestation,\n)
from .bundle import assemble, verify
from .store import EvidenceStore, StoreError, merkle_root, record_content_hash

__version__ = "0.5.0"
