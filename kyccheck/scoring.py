"""Risk scoring. Honest by design: a score is a routing signal, never a verdict."""

FAIL_WEIGHT = 18
WARN_WEIGHT = 7


def score_case(all_findings):
    """all_findings: list of dicts with status. Returns (score, routing, counts).

    The numeric score is a continuous severity measure. Routing is rule based
    on the evidence, because a single definitive content mismatch (a FAIL) is
    worth more than the score alone suggests.
    """
    fails = sum(1 for f in all_findings if f["status"] == "fail")
    warns = sum(1 for f in all_findings if f["status"] == "warn")
    score = min(100, fails * FAIL_WEIGHT + warns * WARN_WEIGHT)

    sanctions_hit = any(f["status"] == "fail" and "sanctions" in f["check"].lower()
                        for f in all_findings)
    if sanctions_hit or fails >= 2 or (fails >= 1 and warns >= 1):
        routing = "escalate"
    elif fails >= 1 or score >= 14:
        routing = "review"
    else:
        routing = "clean"
    return score, routing, {"fail": fails, "warn": warns}


ROUTING_LABEL = {
    "clean": "No red flags found",
    "review": "Manual review suggested",
    "escalate": "Escalate, likely problems",
}

ROUTING_NOTE = {
    "clean": "Every forensic check that could run came back clean or informational. "
             "This does not mean the document is genuine, only that nothing here "
             "looks off. For high value decisions, confirm with the issuer.",
    "review": "Some signals are worth a human look before you trust or reject this "
              "document. Read the findings below.",
    "escalate": "Multiple or strong signals point the wrong way. Treat the document "
                "as unverified until the issuer or a registry confirms it.",
}