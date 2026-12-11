"""An application endpoint that can enforce an analyst-approved query policy."""

from urllib.parse import parse_qs


SEARCH_PATH = "/api/protected/search"
MAX_QUERY_LENGTH = 64
CATALOG = ("Health status", "Service configuration", "Change history")


def search(query_string, active_policy):
    try:
        fields = parse_qs(query_string, keep_blank_values=True, max_num_fields=8)
    except ValueError:
        return 400, {"error": "Invalid search parameters"}
    terms = fields.get("q", [])
    if set(fields) != {"q"} or len(terms) != 1:
        return 400, {"error": "Provide a single search query"}
    term = terms[0]
    if active_policy and len(term) > MAX_QUERY_LENGTH:
        return 403, {"error": "Search query exceeds the approved input limit",
                     "policy_incident": active_policy["incident_id"]}
    return 200, {"results": [item for item in CATALOG if term.casefold() in item.casefold()]}
