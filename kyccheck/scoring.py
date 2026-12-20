"""Risk scoring. Honest by design: a score is a routing signal, never a verdict."""

FAIL_WEIGHT = 18
WARN_WEIGHT = 7


def score_case(all_findings, material_gaps=None):
    """all_findings: list of dicts with status. Returns (score, routing, counts).

    The numeric score is a continuous severity measure. Routing is rule based
    on the evidence, because a single definitive content mismatch (a FAIL) is
    worth more than the score alone suggests.

    material_gaps names the material layers that could not run on this batch.
    A document whose examination was incomplete is never routed clean: saying
    "nothing looks off" would overstate how much was actually checked.
    """
    fails = sum(1 for f in all_findings if f["status"] == "fail")
    warns = sum(1 for f in all_findings if f["status"] == "warn")
    score = min(100, fails * FAIL_WEIGHT + warns * WARN_WEIGHT)

    sanctions_hit = any(f["status"] == "fail" and "sanctions" in f["check"].lower()
                        for f in all_findings)
    if sanctions_hit or fails >= 2 or (fails >= 1 and warns >= 1):
        routing = "escalate"
    elif fails >= 1 or warns >= 1 or score >= 14:
        # Any single flagged signal, including a document that was edited or
        # re-saved after creation, earns a human look. It is never silently
        # routed clean just because the weighted score stays low.
        routing = "review"
    elif material_gaps:
        # Nothing was flagged, but material checks could not run, so the tool
        #cannot honestly claim a clean bill of health.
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