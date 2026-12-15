from __future__ import annotations

from cyberledger_ai.mitre_kb import MitreRagRetriever


def test_mitre_rag_retrieves_relevant_techniques_for_signals() -> None:
    retriever = MitreRagRetriever()

    ssh_hits = retriever.retrieve(["ssh_brute", "username_spray", "auth_failures"], top_k=3)
    ssh_ids = [item.technique_id for item in ssh_hits]
    assert "T1110" in ssh_ids
    assert "T1110.004" in ssh_ids

    web_hits = retriever.retrieve(["sqli", "dotfile_probe"], context_text="union select /.env", top_k=3)
    web_ids = [item.technique_id for item in web_hits]
    assert "T1190" in web_ids
    assert "T1083" in web_ids


def test_mitre_rag_returns_empty_on_blank_query() -> None:
    retriever = MitreRagRetriever()
    assert retriever.retrieve([], context_text="") == []
