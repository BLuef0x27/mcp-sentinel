"""Framework mapping tables.

Findings are tagged with OWASP Top 10 for LLM Applications (2025) categories and
MITRE ATLAS technique IDs. Keeping the human-readable names in one table lets the
reporter print them without the check modules carrying copy around.
"""

from __future__ import annotations

# OWASP Top 10 for LLM Applications, 2025 edition.
OWASP_LLM: dict[str, str] = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

# MITRE ATLAS techniques referenced by the scanner. IDs follow the ATLAS matrix;
# sub-techniques use the ".00x" suffix convention.
MITRE_ATLAS: dict[str, str] = {
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0053": "LLM Plugin Compromise",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0024": "Exfiltration via ML Inference API",
    "AML.T0025": "Exfiltration via Cyber Means",
    "AML.T0029": "Denial of ML Service",
    "AML.T0048": "External Harms",
}


def owasp_label(code: str) -> str:
    return f"{code} {OWASP_LLM.get(code, 'Unknown')}"


def atlas_label(code: str) -> str:
    return f"{code} {MITRE_ATLAS.get(code, 'Unknown')}"
