"""aegis-bot-shield: ARTEX-era & agentic defense toolkit by Inception Engine Systems."""

from .asgi import AegisBotShieldMiddleware
from .github_gate import (
    CommitMeta,
    GateInput,
    GateVerdict,
    evaluate_submission,
    mint_contributor_attestation,
    verify_contributor_attestation,
)
from .passport import (
    MAX_PASSPORT_TTL_SECONDS,
    PassportClaims,
    PassportError,
    ReplayCache,
    mint_passport,
    verify_passport,
)
from .prompt_filter import (
    PromptFilterResult,
    inspect_prompt_or_tool_payload,
    verify_retrieval_receipt,
)
from .soar import build_containment_payload, sign_soar_payload, verify_soar_signature
from .velocity import (
    CoherenceResult,
    VelocityAssessment,
    VelocityTracker,
    compute_payload_simhash,
    hamming_distance,
    inspect_request_coherence,
)

__version__ = "1.1.0"

__all__ = [
    "__version__",
    "AegisBotShieldMiddleware",
    "CommitMeta",
    "GateInput",
    "GateVerdict",
    "evaluate_submission",
    "mint_contributor_attestation",
    "verify_contributor_attestation",
    "MAX_PASSPORT_TTL_SECONDS",
    "PassportClaims",
    "PassportError",
    "ReplayCache",
    "mint_passport",
    "verify_passport",
    "PromptFilterResult",
    "inspect_prompt_or_tool_payload",
    "verify_retrieval_receipt",
    "build_containment_payload",
    "sign_soar_payload",
    "verify_soar_signature",
    "CoherenceResult",
    "VelocityAssessment",
    "VelocityTracker",
    "compute_payload_simhash",
    "hamming_distance",
    "inspect_request_coherence",
]
