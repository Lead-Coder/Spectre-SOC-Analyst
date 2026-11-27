from app.services.rag_service import rag_service


class MitreService:
    def search_techniques(self, query: str, top_k: int = 5):
        return rag_service.search(query, top_k, knowledge_type="mitre")


mitre_service = MitreService()


def observed_mappings(rules):
    observed = {"repeated_auth_failures", "possible_password_spray", "success_after_failures"}
    return [{
        "technique_id": "T1110", "technique_name": "Brute Force", "tactic": "Credential Access",
        "description": "Repeated authentication attempts can indicate systematic credential guessing.",
        "confidence": "possible",
        "justification": rule["explanation"],
        "event_ids": rule["event_ids"],
        "source_url": "https://attack.mitre.org/techniques/T1110/",
    } for rule in sorted(rules, key=lambda item: item["impact"], reverse=True)
      if rule["rule_id"] in observed][:1]
