"""Offline behavioral gate for GitHub PR and Issue AI-slop / Sybil bursts."""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field
from typing import Sequence

_AI_SLOP_PHRASES = (
    "as an ai language model",
    "comprehensive refactor",
    "elevate the codebase",
    "streamline and optimize",
    "let me know if you need anything else",
    "hope this helps",
    "in summary, this pull request",
)

_NOREPLY_SPOOF_RE = re.compile(r"^\d+\+[^@]+@users\.noreply\.github\.com$")


@dataclass(frozen=True)
class CommitMeta:
    """Commit authorship and timing metadata."""

    sha: str
    author_name: str
    author_email: str
    committer_email: str
    message: str
    timestamp: float


@dataclass(frozen=True)
class GateInput:
    """Normalized PR or Issue behavioral attributes."""

    actor: str
    title: str
    body: str
    code_lines_added: int = 0
    test_lines_added: int = 0
    changed_files: int = 0
    recent_submission_timestamps: Sequence[float] = ()
    now_ts: float = 0.0
    commits: Sequence[CommitMeta] = ()
    attestation_token: str = ""


@dataclass(frozen=True)
class GateVerdict:
    """Deterministic behavioral risk decision."""

    score: int
    decision: str  # allow | challenge | block
    reasons: list[str] = field(default_factory=list)
    verified_contributor: bool = False


def mint_contributor_attestation(actor: str, salt_secret: str) -> str:
    """Create a deterministic offline HMAC-SHA256 contributor attestation token."""
    return hmac.new(
        salt_secret.encode("utf-8"),
        actor.strip().lower().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_contributor_attestation(actor: str, token: str, salt_secret: str) -> bool:
    """Verify salted contributor attestation offline in constant time."""
    if not token or not salt_secret:
        return False
    expected = mint_contributor_attestation(actor, salt_secret)
    return hmac.compare_digest(expected, token.strip())


def evaluate_submission(
    submission: GateInput,
    *,
    contributor_salt: str = "",
    burst_window_seconds: float = 300.0,
    burst_threshold: int = 3,
) -> GateVerdict:
    """Score PR or Issue submissions for AI-slop, Sybil bursts, and commit anomalies."""
    score = 0
    reasons: list[str] = []

    verified = False
    if contributor_salt and submission.attestation_token:
        verified = verify_contributor_attestation(
            submission.actor, submission.attestation_token, contributor_salt
        )
        if not verified:
            score += 35
            reasons.append("invalid_contributor_attestation")

    # 1. Burst velocity check
    if submission.recent_submission_timestamps:
        now = submission.now_ts or max(submission.recent_submission_timestamps)
        recent = [
            ts for ts in submission.recent_submission_timestamps if 0 <= (now - ts) <= burst_window_seconds
        ]
        if len(recent) >= burst_threshold:
            score += 35
            reasons.append(f"submission_burst:{len(recent)}_in_{int(burst_window_seconds)}s")

    # 2. Boilerplate diff-to-test ratio & AI-slop phrasing
    if submission.code_lines_added >= 120 and submission.test_lines_added == 0:
        score += 30
        reasons.append("untested_large_diff")
    elif submission.code_lines_added >= 80 and submission.test_lines_added * 10 < submission.code_lines_added:
        score += 15
        reasons.append("low_test_ratio")

    combined_text = f"{submission.title}\n{submission.body}".lower()
    slop_hits = [phrase for phrase in _AI_SLOP_PHRASES if phrase in combined_text]
    if slop_hits:
        score += min(30, 15 * len(slop_hits))
        reasons.append(f"boilerplate_phrases:{len(slop_hits)}")

    if not submission.body.strip() and submission.code_lines_added > 50:
        score += 15
        reasons.append("empty_pr_description")

    # 3. Ghost / copycat commit metadata
    if submission.commits:
        emails = {c.author_email.lower() for c in submission.commits if c.author_email}
        mismatches = sum(
            1
            for c in submission.commits
            if c.author_email and c.committer_email and c.author_email.lower() != c.committer_email.lower()
        )
        if mismatches >= max(1, len(submission.commits) // 2) and not verified:
            score += 20
            reasons.append("author_committer_email_mismatch")

        msgs = [c.message.strip().lower() for c in submission.commits if c.message.strip()]
        if len(msgs) >= 3 and len(set(msgs)) == 1:
            score += 20
            reasons.append("copycat_commit_messages")

        if len(emails) > 1 and any(_NOREPLY_SPOOF_RE.match(e) for e in emails):
            score += 15
            reasons.append("mixed_identity_noreply_commits")

    if verified:
        score = max(0, score - 25)

    score = min(100, score)
    if score >= 60:
        decision = "block"
    elif score >= 30:
        decision = "challenge"
    else:
        decision = "allow"

    return GateVerdict(
        score=score,
        decision=decision,
        reasons=reasons,
        verified_contributor=verified,
    )
