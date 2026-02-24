import requests
import csv
import json
import sys
import re
from urllib.parse import urlparse
from requests.auth import HTTPBasicAuth

# --- CONFIGURATION ---
IQ_SERVER_URL = "http://localhost:8070"  # Replace with your IQ Server URL
USERNAME = "admin"                        # Replace with your username
PASSWORD = "admin"                     # Replace with your password
ROOT_ORG_ID = "ROOT_ORGANIZATION_ID"      # Replace with your Root Org ID (often 'ROOT_ORGANIZATION_ID')
OUTPUT_FILE = "sonatype_all_waivers.csv"
USE_POLICY_VIOLATIONS_FOR_AUTO = True  # Prefer violations API for reliable auto/manual detection
USE_REPORT_BASED_APP_VIOLATIONS = True  # For apps, fallback to report payload when policyViolations API is empty
DEBUG_MAX_APPS_TO_PROCESS = 20  # Set to None to process all apps
DEBUG_POLICY_ENRICHMENT = True  # Print policy enrichment stats for Root Org waiver rows
DEBUG_DUMP_OWNER_IDS = ["app1"]  # Example: ["app1", "ROOT_ORGANIZATION_ID"]
DEBUG_DUMP_OWNER_NAMES = []  # Example: ["Root Organization > app1", "Root Organization"]
DEBUG_DUMP_FIRST_NON_EMPTY = True  # Write one sample dump even if ID/name filters do not match
DEBUG_VIOLATIONS_LOOKUP = True  # Print policy-violations endpoint attempts for matched owners
DEBUG_DUMP_VIOLATIONS_PAYLOAD = True  # Write raw policy-violations payload for matched owners
DEBUG_REPORT_LOOKUP = True  # Print report endpoint attempts for matched app owners

# --- API CLIENT ---
class IQClient:
    def __init__(self, base_url, user, pwd):
        self.base_url = base_url.rstrip('/')
        self.auth = HTTPBasicAuth(user, pwd)
        self.headers = {'Accept': 'application/json'}

    def get(self, endpoint, allowed_statuses=None):
        url = f"{self.base_url}{endpoint}"
        allowed_statuses = set(allowed_statuses or [])
        try:
            response = requests.get(url, auth=self.auth, headers=self.headers)
            if response.status_code in allowed_statuses:
                return None
            response.raise_for_status()
            if not response.text or not response.text.strip():
                return None
            try:
                return response.json()
            except json.JSONDecodeError:
                # Some IQ endpoints can return 200 with empty/non-JSON body.
                return None
        except requests.exceptions.RequestException as e:
            print(f"Error fetching {url}: {e}")
            return None

    def get_with_status(self, endpoint, allowed_statuses=None):
        """
        Returns (status_code, json_payload_or_none) for debug/endpoint probing.
        """
        url = f"{self.base_url}{endpoint}"
        allowed_statuses = set(allowed_statuses or [])
        try:
            response = requests.get(url, auth=self.auth, headers=self.headers)
            status = response.status_code
            if status in allowed_statuses:
                return status, None
            response.raise_for_status()
            if not response.text or not response.text.strip():
                return status, None
            try:
                return status, response.json()
            except json.JSONDecodeError:
                return status, None
        except requests.exceptions.RequestException:
            return None, None

# --- LOGIC ---

_VIOLATION_CACHE = {}
_POLICY_CACHE = {}
_POLICY_INDEX = None
_FIRST_DUMP_WRITTEN = False
_APPS_PROCESSED = 0
_FIRST_VIOLATIONS_DUMP_WRITTEN = False
_FIRST_REPORT_DUMP_WRITTEN = False


def _collect_values_by_key_fragment(obj, key_fragment, out):
    """
    Recursively collect values where key contains a fragment.
    """
    if isinstance(obj, dict):
        for k, v in obj.items():
            if key_fragment in k.lower():
                out.append(v)
            _collect_values_by_key_fragment(v, key_fragment, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_values_by_key_fragment(item, key_fragment, out)


def _collect_values_by_key_fragments(obj, fragments, out):
    """
    Recursively collect values where key contains all fragments.
    """
    if isinstance(obj, dict):
        for k, v in obj.items():
            lk = k.lower()
            if all(fragment in lk for fragment in fragments):
                out.append(v)
            _collect_values_by_key_fragments(v, fragments, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_values_by_key_fragments(item, fragments, out)


def _first_non_empty_scalar(values):
    for v in values:
        if isinstance(v, str) and v.strip():
            return v
        if isinstance(v, (int, float, bool)):
            return v
    return None


def _recursive_scalar_candidates(obj, key_patterns):
    """
    key_patterns: list of tuple[str, ...], each tuple means all fragments must be present in key.
    """
    found = []
    for pattern in key_patterns:
        temp = []
        _collect_values_by_key_fragments(obj, pattern, temp)
        found.extend(temp)
    flattened = []
    for value in found:
        if isinstance(value, list):
            flattened.extend(value)
        else:
            flattened.append(value)
    return flattened


def extract_violation_ids(waiver):
    """
    Extract one or more policy violation IDs from heterogeneous waiver payloads.
    """
    if not isinstance(waiver, dict):
        return []

    ids = []
    direct_candidates = [
        waiver.get("policyViolationId"),
        waiver.get("policyViolationIds"),
        waiver.get("violationId"),
        waiver.get("violationIds"),
    ]
    ids.extend(direct_candidates)

    recursive_candidates = []
    _collect_values_by_key_fragment(waiver, "violation", recursive_candidates)
    ids.extend(recursive_candidates)

    normalized = []
    seen = set()
    for value in ids:
        if isinstance(value, str):
            if value and value not in seen:
                seen.add(value)
                normalized.append(value)
        elif isinstance(value, dict):
            vid = value.get("id") or value.get("policyViolationId") or value.get("violationId")
            if isinstance(vid, str) and vid and vid not in seen:
                seen.add(vid)
                normalized.append(vid)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, str) and item and item not in seen:
                    seen.add(item)
                    normalized.append(item)
                elif isinstance(item, dict):
                    vid = item.get("id") or item.get("policyViolationId") or item.get("violationId")
                    if isinstance(vid, str) and vid and vid not in seen:
                        seen.add(vid)
                        normalized.append(vid)
    return normalized


def extract_component_name(waiver, violation):
    """
    Best-effort component name extraction.
    """
    candidates = []
    if isinstance(waiver, dict):
        coords = ((waiver.get("componentIdentifier") or {}).get("coordinates") or {})
        if isinstance(coords, dict):
            group_id = coords.get("groupId")
            artifact_id = coords.get("artifactId")
            version = coords.get("version")
            if group_id and artifact_id and version:
                return f"{group_id}:{artifact_id}:{version}"
            if artifact_id and version:
                return f"{artifact_id}:{version}"
        candidates.extend([
            waiver.get("componentName"),
            waiver.get("componentDisplayName"),
            waiver.get("component"),
            waiver.get("associatedPackageUrl"),
            waiver.get("artifactId"),
            waiver.get("packageUrl"),
            (waiver.get("displayName") or {}).get("name"),
        ])
    if isinstance(violation, dict):
        candidates.extend([
            violation.get("componentName"),
            violation.get("componentDisplayName"),
            violation.get("component"),
            (violation.get("componentIdentifier") or {}).get("coordinates"),
            (violation.get("componentIdentifier") or {}).get("packageUrl"),
            (violation.get("componentIdentifier") or {}).get("displayName"),
            violation.get("packageUrl"),
        ])
    for c in candidates:
        if isinstance(c, str) and c.strip():
            return c
    # Schema-agnostic fallbacks.
    generic = _recursive_scalar_candidates(
        waiver,
        [("component", "name"), ("component",), ("package", "url"), ("coordinates",)],
    )
    candidate = _first_non_empty_scalar(generic)
    if isinstance(candidate, str):
        return candidate
    generic = _recursive_scalar_candidates(
        violation,
        [("component", "name"), ("component",), ("package", "url"), ("coordinates",)],
    )
    candidate = _first_non_empty_scalar(generic)
    if isinstance(candidate, str):
        return candidate
    return ""


def get_policy_violation_details(client, violation_id):
    """
    Fetch policy violation details by ID with caching and wrapper handling.
    """
    if not violation_id:
        return None
    if violation_id in _VIOLATION_CACHE:
        return _VIOLATION_CACHE[violation_id]

    candidate_endpoints = [
        f"/api/v2/policyViolations/{violation_id}",
        f"/api/v2/policyViolation/{violation_id}",
    ]
    data = None
    for endpoint in candidate_endpoints:
        payload = client.get(endpoint, allowed_statuses={404})
        if not payload:
            continue
        if isinstance(payload, dict) and isinstance(payload.get("policyViolation"), dict):
            data = payload["policyViolation"]
            break
        if isinstance(payload, dict):
            data = payload
            break

    _VIOLATION_CACHE[violation_id] = data
    return data


def get_policy_details(client, policy_id):
    """
    Fetch policy details by ID with caching and wrapper handling.
    """
    if not policy_id:
        return None
    if policy_id in _POLICY_CACHE:
        return _POLICY_CACHE[policy_id]

    candidate_endpoints = [
        f"/api/v2/policies/{policy_id}",
        f"/api/v2/policy/{policy_id}",
    ]
    data = None
    for endpoint in candidate_endpoints:
        payload = client.get(endpoint, allowed_statuses={404})
        if not payload:
            continue
        if isinstance(payload, dict) and isinstance(payload.get("policy"), dict):
            data = payload["policy"]
            break
        if isinstance(payload, dict):
            data = payload
            break

    if not data:
        data = build_policy_index(client).get(policy_id)

    _POLICY_CACHE[policy_id] = data
    return data


def _normalize_policy_item(item):
    if not isinstance(item, dict):
        return None
    if isinstance(item.get("policy"), dict):
        item = item["policy"]
    policy_id = item.get("id")
    if not isinstance(policy_id, str) or not policy_id:
        return None
    return item


def build_policy_index(client):
    """
    Build an in-memory index of policies by ID from list endpoints.
    """
    global _POLICY_INDEX
    if isinstance(_POLICY_INDEX, dict):
        return _POLICY_INDEX

    index = {}
    candidate_endpoints = [
        "/api/v2/policies",
        "/api/v2/policy",
    ]
    for endpoint in candidate_endpoints:
        payload = client.get(endpoint, allowed_statuses={404})
        policies = extract_list(payload, ["policies", "items", "results"])
        if not policies:
            continue
        for p in policies:
            normalized = _normalize_policy_item(p)
            if normalized:
                index[normalized["id"]] = normalized
        if index:
            break

    _POLICY_INDEX = index
    return _POLICY_INDEX

def get_applicable_auto_waiver(client, violation_id):
    """
    Returns auto-waiver payload if an applicable auto-waiver exists.
    """
    if not violation_id:
        return None
    return client.get(
        f"/api/v2/policyViolations/{violation_id}/applicableAutoWaiver",
        allowed_statuses={404},
    )


def is_auto_waived(client, violation_id):
    """
    Checks if a specific violation was waived via an Auto-Waiver.
    """
    if not violation_id:
        return "Unknown"

    data = get_applicable_auto_waiver(client, violation_id)
    # If the response contains auto-waiver data, it's an auto-waiver
    if data and (data.get('id') or data.get('autoPolicyWaiverId')):
        return "Yes (Auto)"
    return "No (Manual)"


def get_applicable_waivers(client, violation_id):
    """
    Returns list of waivers applicable to a policy violation (manual and possibly others).
    """
    if not violation_id:
        return []
    payload = client.get(
        f"/api/v2/policyViolations/{violation_id}/applicableWaivers",
        allowed_statuses={404},
    )
    waivers = extract_list(payload, ["activeWaivers", "policyWaivers", "waivers", "items", "results"])
    if waivers:
        return waivers
    if isinstance(payload, dict):
        for v in payload.values():
            if isinstance(v, list):
                return [x for x in v if isinstance(x, dict)]
    return []


def resolve_auto_status(client, waiver, violation_id):
    """
    Determine auto/manual using explicit waiver fields first, then violation lookup.
    """
    if isinstance(waiver, dict):
        explicit = [
            waiver.get("isAutoWaiver"),
            waiver.get("autoWaiver"),
            waiver.get("automated"),
            waiver.get("auto"),
        ]
        for value in explicit:
            if value is True:
                return "Yes (Auto)"
            if value is False:
                return "No (Manual)"

        text_flags = [
            waiver.get("waiverType"),
            waiver.get("type"),
            waiver.get("origin"),
            waiver.get("source"),
            waiver.get("createdByType"),
        ]
        for value in text_flags:
            if isinstance(value, str):
                upper = value.upper()
                if "AUTO" in upper:
                    return "Yes (Auto)"
                if "MANUAL" in upper:
                    return "No (Manual)"
        recursive_auto_values = _recursive_scalar_candidates(
            waiver,
            [("auto",), ("automated",), ("waiver", "type"), ("created", "type")],
        )
        for value in recursive_auto_values:
            if value is True:
                return "Yes (Auto)"
            if value is False:
                return "No (Manual)"
            if isinstance(value, str):
                upper = value.upper()
                if "AUTO" in upper:
                    return "Yes (Auto)"
                if "MANUAL" in upper:
                    return "No (Manual)"

    if violation_id:
        return is_auto_waived(client, violation_id)
    return "Unknown"


def extract_list(payload, keys):
    """
    Returns a list from common IQ response shapes.
    """
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        return []
    for key in keys:
        value = payload.get(key)
        if isinstance(value, list):
            return value
    # Some IQ responses use scope-specific list keys.
    for value in payload.values():
        if isinstance(value, list):
            return value
    return []


def unwrap_violation_record(record):
    """
    IQ responses may wrap violation details under nested keys.
    """
    if not isinstance(record, dict):
        return {}
    for key in ("policyViolation", "violation", "item"):
        wrapped = record.get(key)
        if isinstance(wrapped, dict):
            return wrapped
    return record


def collect_violation_like_dicts(obj, out):
    """
    Recursively collect dicts that look like policy-violation records.
    """
    if isinstance(obj, dict):
        signal_keys = {
            "id",
            "policyViolationId",
            "violationId",
            "isWaived",
            "waived",
            "policyViolationState",
            "policyId",
            "policyName",
            "componentIdentifier",
            "associatedPackageUrl",
            "packageUrl",
            "vulnerabilityId",
        }
        if any(k in obj for k in signal_keys):
            out.append(unwrap_violation_record(obj))
        for value in obj.values():
            if isinstance(value, (dict, list)):
                collect_violation_like_dicts(value, out)
    elif isinstance(obj, list):
        for item in obj:
            collect_violation_like_dicts(item, out)


def flatten_grouped_policy_violations(payload, owner_type=None, owner_id=None, owner_public_id=None):
    """
    Flattens grouped policy-violations responses into a plain list of violation dicts.
    Supports shapes like:
      {"applicationViolations":[{"application":{...},"policyViolations":[...]}]}
      {"organizationViolations":[{"organization":{...},"policyViolations":[...]}]}
    """
    if not isinstance(payload, dict):
        return []

    grouped_keys = ["applicationViolations", "organizationViolations"]
    flattened = []

    for grouped_key in grouped_keys:
        grouped = payload.get(grouped_key)
        if not isinstance(grouped, list):
            continue
        for entry in grouped:
            if not isinstance(entry, dict):
                continue

            owner_meta = None
            if owner_type == "application":
                owner_meta = entry.get("application")
            elif owner_type == "organization":
                owner_meta = entry.get("organization")

            if isinstance(owner_meta, dict):
                meta_ids = {
                    owner_meta.get("id"),
                    owner_meta.get("publicId"),
                    owner_meta.get("name"),
                }
                expected_ids = {owner_id, owner_public_id}
                if expected_ids - {None} and meta_ids.isdisjoint(expected_ids):
                    continue

            pvs = entry.get("policyViolations")
            if isinstance(pvs, list):
                flattened.extend([pv for pv in pvs if isinstance(pv, dict)])

    return flattened


def _collect_report_ids(obj, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            lk = k.lower()
            if lk in ("reportid", "report_id", "latestreportid", "id") and isinstance(v, str) and v:
                out.append(v)
            _collect_report_ids(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_report_ids(item, out)


def _collect_latest_waived_records(obj, out):
    """
    Recursively collects dict records that look like report violations and are waived.
    """
    if isinstance(obj, dict):
        if is_waived_violation(obj):
            out.append(obj)
        for v in obj.values():
            if isinstance(v, (dict, list)):
                _collect_latest_waived_records(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_latest_waived_records(item, out)


def _looks_like_report_payload(payload):
    if isinstance(payload, list):
        for item in payload:
            if isinstance(item, dict) and _looks_like_report_payload(item):
                return True
        return False
    if not isinstance(payload, dict):
        return False
    signal_keys = {
        "components",
        "policyViolations",
        "violations",
        "reportDataUrl",
        "policyEvaluationResult",
        "reportId",
    }
    # Treat report index/list entries (with reportDataUrl but no violation content)
    # as metadata, not as final payload.
    if "reportDataUrl" in payload and not any(k in payload for k in ("components", "policyViolations", "violations", "policyEvaluationResult")):
        return False
    return any(k in payload for k in signal_keys)


def _report_payload_has_content(payload):
    """
    True when report payload has non-empty violation/component-like content.
    """
    if isinstance(payload, dict):
        for key in ("components", "policyViolations", "violations"):
            value = payload.get(key)
            if isinstance(value, list) and value:
                return True
    return False


def _report_item_sort_key(item):
    """
    Prefer release stage and most recent evaluationDate first.
    """
    if not isinstance(item, dict):
        return (0, "")
    stage = (item.get("stage") or "").lower()
    stage_rank = 1 if stage == "release" else 0
    eval_date = item.get("evaluationDate") or ""
    return (stage_rank, eval_date)


def extract_report_id_from_item(item):
    if not isinstance(item, dict):
        return ""
    for key in ("reportId", "id"):
        value = item.get(key)
        if isinstance(value, str) and value:
            return value
    for key in ("reportDataUrl", "reportDataURL", "reportDataUri", "reportHtmlUrl"):
        value = item.get(key)
        if not isinstance(value, str):
            continue
        m = re.search(r"/report[s]?/([a-f0-9]{32,36})", value)
        if m:
            return m.group(1)
        m = re.search(r"/reports/([a-f0-9]{32,36})/", value)
        if m:
            return m.group(1)
    return ""


def fetch_app_report_entries(client, app_id, app_public_id=None):
    identifiers = [app_id]
    if app_public_id and app_public_id not in identifiers:
        identifiers.append(app_public_id)
    for ident in identifiers:
        payload = client.get(f"/api/v2/reports/applications/{ident}", allowed_statuses={404})
        if isinstance(payload, list):
            entries = [x for x in payload if isinstance(x, dict)]
            if entries:
                return entries
    return []


def fetch_app_policy_report(client, app_id, app_public_id, report_id, owner_name=None):
    """
    Fetches report policy payload from:
    /api/v2/applications/{publicId_or_id}/reports/{reportId}/policy
    """
    identifiers = []
    if app_public_id:
        identifiers.append(app_public_id)
    identifiers.append(app_id)

    should_debug = (
        DEBUG_REPORT_LOOKUP
        and (
            app_id in DEBUG_DUMP_OWNER_IDS
            or (app_public_id and app_public_id in DEBUG_DUMP_OWNER_IDS)
            or (owner_name and owner_name in DEBUG_DUMP_OWNER_NAMES)
        )
    )

    for ident in identifiers:
        endpoint = f"/api/v2/applications/{ident}/reports/{report_id}/policy"
        status, payload = client.get_with_status(endpoint, allowed_statuses={404})
        if should_debug:
            ptype = type(payload).__name__ if payload is not None else "None"
            keys = list(payload.keys())[:8] if isinstance(payload, dict) else []
            print(f"    Report policy probe: {status} {endpoint} payload={ptype} keys={keys}")
        if isinstance(payload, dict) and isinstance(payload.get("components"), list):
            return payload
    return None


def _component_name_from_policy_report_component(component):
    if not isinstance(component, dict):
        return ""
    coords = ((component.get("componentIdentifier") or {}).get("coordinates") or {})
    if isinstance(coords, dict):
        group_id = coords.get("groupId")
        artifact_id = coords.get("artifactId")
        version = coords.get("version")
        name = coords.get("name")
        if group_id and artifact_id and version:
            return f"{group_id}:{artifact_id}:{version}"
        if artifact_id and version:
            return f"{artifact_id}:{version}"
        if name and version:
            return f"{name}:{version}"
    for field in ("displayName", "packageUrl"):
        value = component.get(field)
        if isinstance(value, str) and value:
            return value
    return ""


def _constraint_names_from_policy_violation(violation):
    constraints = violation.get("constraints")
    if not isinstance(constraints, list):
        return ""
    names = []
    for c in constraints:
        if isinstance(c, dict):
            name = c.get("constraintName") or c.get("name")
            if isinstance(name, str) and name:
                names.append(name)
    # preserve order while deduping
    result = []
    seen = set()
    for n in names:
        if n not in seen:
            seen.add(n)
            result.append(n)
    return "; ".join(result)


def get_waived_violations_from_app_policy_report(client, app_id, app_public_id, owner_name):
    entries = fetch_app_report_entries(client, app_id, app_public_id)
    if not entries:
        return []

    sorted_entries = sorted(entries, key=_report_item_sort_key, reverse=True)
    rows = []
    seen_violation_ids = set()

    for entry in sorted_entries:
        report_id = extract_report_id_from_item(entry)
        if not report_id:
            continue
        payload = fetch_app_policy_report(client, app_id, app_public_id, report_id, owner_name=owner_name)
        if not payload:
            continue

        components = payload.get("components") or []
        for component in components:
            if not isinstance(component, dict):
                continue
            component_name = _component_name_from_policy_report_component(component)
            package_url = component.get("packageUrl") or ""
            violations = component.get("violations") or []
            for v in violations:
                if not isinstance(v, dict):
                    continue
                if not v.get("waived"):
                    continue

                violation_id = v.get("policyViolationId") or ""
                if violation_id and violation_id in seen_violation_ids:
                    continue
                if violation_id:
                    seen_violation_ids.add(violation_id)

                waived_with_auto = v.get("waivedWithAutoWaiver") is True
                primary_waiver = {}
                auto_payload = None

                # Use policy-report waiver flags to choose the applicable endpoint.
                if violation_id:
                    if waived_with_auto:
                        auto_payload = get_applicable_auto_waiver(client, violation_id) or {}
                        auto_status = "Yes (Auto)"
                    else:
                        applicable_waivers = get_applicable_waivers(client, violation_id)
                        primary_waiver = applicable_waivers[0] if applicable_waivers else {}
                        auto_status = "No (Manual)"
                else:
                    auto_status = "Unknown"

                rows.append({
                    "Scope Type": "Application",
                    "Scope Name": owner_name,
                    "Waiver ID": (
                        primary_waiver.get("policyWaiverId")
                        or primary_waiver.get("waiverId")
                        or primary_waiver.get("id")
                        or (auto_payload or {}).get("autoPolicyWaiverId")
                        or ""
                    ),
                    "Policy ID": v.get("policyId") or "",
                    "Policy Name": v.get("policyName") or "",
                    "Threat Level": v.get("policyThreatLevel") or "",
                    "Constraint Name": _constraint_names_from_policy_violation(v),
                    "Component": component_name,
                    "Package URL": package_url or primary_waiver.get("associatedPackageUrl") or "",
                    "Vulnerability ID": primary_waiver.get("vulnerabilityId") or "",
                    "Policy Violation ID": violation_id,
                    "Comment": (
                        primary_waiver.get("comment")
                        or primary_waiver.get("reasonText")
                        or ""
                    ),
                    "Created By": (
                        primary_waiver.get("creatorName")
                        or primary_waiver.get("creatorId")
                        or (auto_payload or {}).get("creatorName")
                        or (auto_payload or {}).get("creatorId")
                        or ""
                    ),
                    "Expiry Time": (
                        primary_waiver.get("expiryTime")
                        or primary_waiver.get("expiresAt")
                        or primary_waiver.get("expirationTime")
                        or ""
                    ),
                    "Created Time": (
                        primary_waiver.get("createTime")
                        or (auto_payload or {}).get("createTime")
                        or ""
                    ),
                    "Matcher Strategy": primary_waiver.get("matcherStrategy") or "",
                    "Auto-Waived": auto_status,
                })
        if rows:
            # Prefer latest stage with data; stop once rows are found.
            break

    return rows


def _payload_has_waived_records(payload):
    records = []
    _collect_latest_waived_records(payload, records)
    return len(records) > 0


def _endpoint_from_url(base_url, value):
    if not isinstance(value, str) or not value:
        return None
    if value.startswith("/"):
        return value
    if value.startswith("api/"):
        return f"/{value}"
    if value.startswith("http://") or value.startswith("https://"):
        parsed = urlparse(value)
        if parsed.netloc and base_url.rstrip("/").endswith(parsed.netloc):
            return parsed.path + (f"?{parsed.query}" if parsed.query else "")
    return None


def fetch_latest_report_payload_for_app(client, app_id, app_public_id, app_name):
    identifiers = [app_id]
    if app_public_id and app_public_id not in identifiers:
        identifiers.append(app_public_id)

    should_debug = (
        DEBUG_REPORT_LOOKUP
        and (
            app_id in DEBUG_DUMP_OWNER_IDS
            or (app_public_id and app_public_id in DEBUG_DUMP_OWNER_IDS)
            or (app_name and app_name in DEBUG_DUMP_OWNER_NAMES)
        )
    )

    # 1) Endpoints that may already contain latest report payload.
    direct_candidates = []
    for ident in identifiers:
        direct_candidates.extend([
            f"/api/v2/reports/applications/{ident}",
            f"/api/v2/applications/{ident}/reports/latest",
            f"/api/v2/reports?applicationId={ident}&latest=true",
            f"/api/v2/reports?publicId={ident}&latest=true",
        ])

    fallback_best_payload = None
    for endpoint in direct_candidates:
        status, payload = client.get_with_status(endpoint, allowed_statuses={404})
        if should_debug:
            ptype = type(payload).__name__ if payload is not None else "None"
            keys = list(payload.keys())[:8] if isinstance(payload, dict) else []
            length = len(payload) if isinstance(payload, list) else None
            suffix = f" len={length}" if length is not None else ""
            print(f"    Report probe: {status} {endpoint} payload={ptype}{suffix} keys={keys}")
        if _looks_like_report_payload(payload):
            if _payload_has_waived_records(payload):
                return payload
            if fallback_best_payload is None and _report_payload_has_content(payload):
                fallback_best_payload = payload
        if isinstance(payload, list) and payload:
            sorted_items = sorted(
                [item for item in payload if isinstance(item, dict)],
                key=_report_item_sort_key,
                reverse=True,
            )
            report_data_endpoints = []
            report_ids_from_list = []
            best_payload = None
            for item in sorted_items:
                rd = (
                    item.get("reportDataUrl")
                    or item.get("reportDataURL")
                    or item.get("reportDataUri")
                )
                ep = _endpoint_from_url(client.base_url, rd)
                if ep:
                    report_data_endpoints.append(ep)
                rid = extract_report_id_from_item(item)
                if isinstance(rid, str) and rid:
                    report_ids_from_list.append(rid)

            for ep in report_data_endpoints:
                status2, payload2 = client.get_with_status(ep, allowed_statuses={404})
                if should_debug:
                    ptype2 = type(payload2).__name__ if payload2 is not None else "None"
                    keys2 = list(payload2.keys())[:8] if isinstance(payload2, dict) else []
                    print(f"    Report data probe: {status2} {ep} payload={ptype2} keys={keys2}")
                if _looks_like_report_payload(payload2) and _payload_has_waived_records(payload2):
                    return payload2
                if best_payload is None and _looks_like_report_payload(payload2) and _report_payload_has_content(payload2):
                    best_payload = payload2

            for rid in report_ids_from_list:
                detail_eps = [
                    f"/api/v2/reports/{rid}",
                    f"/api/v2/reports/{rid}/raw",
                    f"/api/v2/reports/applications/{app_id}/{rid}",
                    f"/api/v2/reports/applications/{app_id}/{rid}/raw",
                ]
                if app_public_id:
                    detail_eps.extend([
                        f"/api/v2/reports/applications/{app_public_id}/{rid}",
                        f"/api/v2/reports/applications/{app_public_id}/{rid}/raw",
                    ])
                for detail_ep in detail_eps:
                    status2, payload2 = client.get_with_status(detail_ep, allowed_statuses={404})
                    if should_debug:
                        ptype2 = type(payload2).__name__ if payload2 is not None else "None"
                        keys2 = list(payload2.keys())[:8] if isinstance(payload2, dict) else []
                        print(f"    Report id probe: {status2} {detail_ep} payload={ptype2} keys={keys2}")
                    if _looks_like_report_payload(payload2) and _payload_has_waived_records(payload2):
                        return payload2
                    if best_payload is None and _looks_like_report_payload(payload2) and _report_payload_has_content(payload2):
                        best_payload = payload2

            if best_payload is not None:
                fallback_best_payload = fallback_best_payload or best_payload

    # 2) Discover report IDs then fetch report detail.
    report_ids = []
    listing_candidates = []
    for ident in identifiers:
        listing_candidates.extend([
            f"/api/v2/reports/applications/{ident}",
            f"/api/v2/applications/{ident}/reports",
            f"/api/v2/reports?applicationId={ident}",
            f"/api/v2/reports?publicId={ident}",
        ])

    for endpoint in listing_candidates:
        status, payload = client.get_with_status(endpoint, allowed_statuses={404})
        if should_debug:
            ptype = type(payload).__name__ if payload is not None else "None"
            keys = list(payload.keys())[:8] if isinstance(payload, dict) else []
            length = len(payload) if isinstance(payload, list) else None
            suffix = f" len={length}" if length is not None else ""
            print(f"    Report list probe: {status} {endpoint} payload={ptype}{suffix} keys={keys}")
        if payload:
            _collect_report_ids(payload, report_ids)
            if isinstance(payload, list):
                for item in payload:
                    if not isinstance(item, dict):
                        continue
                    rid = extract_report_id_from_item(item)
                    if rid:
                        report_ids.append(rid)
                    ep = _endpoint_from_url(
                        client.base_url,
                        item.get("reportDataUrl") or item.get("reportDataURL") or item.get("reportDataUri"),
                    )
                    if ep:
                        report_ids.append(ep)

    # Preserve order while deduping.
    deduped_ids = []
    seen = set()
    for rid in report_ids:
        if rid not in seen:
            seen.add(rid)
            deduped_ids.append(rid)

    detail_candidates = []
    for rid in deduped_ids[:20]:
        if rid.startswith("/"):
            detail_candidates.append(rid)
            continue
        detail_candidates.extend([
            f"/api/v2/reports/{rid}",
            f"/api/v2/reports/{rid}/raw",
            f"/api/v2/reports/applications/{app_id}/{rid}",
            f"/api/v2/reports/applications/{app_id}/{rid}/raw",
        ])
        if app_public_id:
            detail_candidates.extend([
                f"/api/v2/reports/applications/{app_public_id}/{rid}",
                f"/api/v2/reports/applications/{app_public_id}/{rid}/raw",
            ])

    best_payload = None
    for endpoint in detail_candidates:
        status, payload = client.get_with_status(endpoint, allowed_statuses={404})
        if should_debug:
            ptype = type(payload).__name__ if payload is not None else "None"
            keys = list(payload.keys())[:8] if isinstance(payload, dict) else []
            print(f"    Report detail probe: {status} {endpoint} payload={ptype} keys={keys}")
        if _looks_like_report_payload(payload) and _payload_has_waived_records(payload):
            return payload
        if best_payload is None and _looks_like_report_payload(payload) and _report_payload_has_content(payload):
            best_payload = payload

    return best_payload or fallback_best_payload


def get_waived_violations_from_app_report(client, app_id, app_public_id, owner_name):
    payload = fetch_latest_report_payload_for_app(client, app_id, app_public_id, owner_name)
    if not payload:
        return []

    global _FIRST_REPORT_DUMP_WRITTEN
    should_dump = (
        DEBUG_DUMP_VIOLATIONS_PAYLOAD
        and not _FIRST_REPORT_DUMP_WRITTEN
        and (
            app_id in DEBUG_DUMP_OWNER_IDS
            or (app_public_id and app_public_id in DEBUG_DUMP_OWNER_IDS)
            or owner_name in DEBUG_DUMP_OWNER_NAMES
        )
    )
    if should_dump:
        debug_file = f"debug_report_payload_application_{app_id}.json"
        try:
            with open(debug_file, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            print(f"    Debug: wrote report payload to {debug_file}")
            _FIRST_REPORT_DUMP_WRITTEN = True
        except IOError as e:
            print(f"    Debug dump failed for report payload application {app_id}: {e}")

    raw = []
    _collect_latest_waived_records(payload, raw)
    if not raw:
        return []

    deduped = []
    seen = set()
    for c in raw:
        key = (
            c.get("id")
            or c.get("policyViolationId")
            or c.get("violationId")
            or f"{c.get('policyId','')}|{c.get('packageUrl','')}|{c.get('associatedPackageUrl','')}|{c.get('vulnerabilityId','')}"
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(c)

    rows = []
    for unwrapped in deduped:
        violation_id = extract_violation_id(unwrapped)
        violation = get_policy_violation_details(client, violation_id) if violation_id else unwrapped
        effective = violation or unwrapped
        applicable_waivers = get_applicable_waivers(client, violation_id) if violation_id else []
        primary_waiver = applicable_waivers[0] if applicable_waivers else {}
        policy_id = (
            effective.get("policyId")
            or (effective.get("policy") or {}).get("id")
            or unwrapped.get("policyId")
            or (unwrapped.get("policy") or {}).get("id")
        )
        policy = get_policy_details(client, policy_id)
        auto_status = is_auto_waived(client, violation_id) if violation_id else "Unknown"

        rows.append({
            "Scope Type": "Application",
            "Scope Name": owner_name,
            "Waiver ID": (
                primary_waiver.get("policyWaiverId")
                or primary_waiver.get("waiverId")
                or primary_waiver.get("id")
                or effective.get("policyWaiverId")
                or effective.get("waiverId")
                or ""
            ),
            "Policy ID": policy_id or "",
            "Policy Name": (
                effective.get("policyName")
                or (effective.get("policy") or {}).get("name")
                or (policy or {}).get("name")
                or ""
            ),
            "Threat Level": (
                effective.get("threatLevel")
                or (effective.get("policy") or {}).get("threatLevel")
                or (policy or {}).get("threatLevel")
                or ""
            ),
            "Constraint Name": (
                effective.get("constraintName")
                or ((effective.get("constraint") or {}).get("name") if isinstance(effective.get("constraint"), dict) else None)
                or ((policy or {}).get("constraint") or {}).get("name")
                or ""
            ),
            "Component": extract_component_name(effective, effective),
            "Package URL": (
                effective.get("associatedPackageUrl")
                or effective.get("packageUrl")
                or (effective.get("componentIdentifier") or {}).get("packageUrl")
                or ""
            ),
            "Vulnerability ID": effective.get("vulnerabilityId") or "",
            "Policy Violation ID": violation_id or "",
            "Comment": (
                primary_waiver.get("comment")
                or effective.get("comment")
                or effective.get("reasonText")
                or effective.get("reason")
                or effective.get("notes")
                or ""
            ),
            "Created By": (
                primary_waiver.get("creatorName")
                or primary_waiver.get("creatorId")
                or effective.get("creatorName")
                or effective.get("creatorId")
                or effective.get("ownerName")
                or effective.get("createdBy")
                or ""
            ),
            "Expiry Time": (
                primary_waiver.get("expiryTime")
                or primary_waiver.get("expiresAt")
                or primary_waiver.get("expirationTime")
                or effective.get("expiryTime")
                or effective.get("expiresAt")
                or effective.get("expirationTime")
                or ""
            ),
            "Created Time": effective.get("createTime") or "",
            "Matcher Strategy": effective.get("matcherStrategy") or "",
            "Auto-Waived": auto_status,
        })
    return rows


def extract_violation_id(violation):
    if not isinstance(violation, dict):
        return ""
    candidates = [
        violation.get("id"),
        violation.get("policyViolationId"),
        violation.get("violationId"),
    ]
    for value in candidates:
        if isinstance(value, str) and value:
            return value
    ids = extract_violation_ids(violation)
    return ids[0] if ids else ""


def is_waived_violation(violation):
    if not isinstance(violation, dict):
        return False
    bool_flags = [
        violation.get("isWaived"),
        violation.get("waived"),
        violation.get("policyWaived"),
    ]
    for value in bool_flags:
        if value is True:
            return True
    state_fields = [
        violation.get("state"),
        violation.get("status"),
        violation.get("policyViolationState"),
        violation.get("waiverState"),
        violation.get("action"),
    ]
    for value in state_fields:
        if isinstance(value, str) and "WAIV" in value.upper():
            return True
    recursive = []
    _collect_values_by_key_fragment(violation, "waiv", recursive)
    for value in recursive:
        if value is True:
            return True
        if isinstance(value, str) and "WAIV" in value.upper():
            return True
    return False


def fetch_policy_violations(
    client,
    owner_type,
    owner_id,
    owner_public_id=None,
    owner_name=None,
    stage_filters=None,
    report_ids=None,
):
    identifiers = [owner_id]
    if owner_public_id and owner_public_id not in identifiers:
        identifiers.append(owner_public_id)

    stage_filters = [s for s in (stage_filters or []) if isinstance(s, str) and s]
    report_ids = [r for r in (report_ids or []) if isinstance(r, str) and r]

    candidate_endpoints = []
    for ident in identifiers:
        base = [
            f"/api/v2/policyViolations?ownerType={owner_type}&ownerId={ident}&type=waived",
            f"/api/v2/policyViolations?ownerType={owner_type}&ownerId={ident}&waived=true",
            f"/api/v2/policyViolations?ownerType={owner_type}&ownerId={ident}",
            f"/api/v2/policyViolations?scopeOwnerType={owner_type}&scopeOwnerId={ident}&type=waived",
            f"/api/v2/policyViolations?scopeOwnerType={owner_type}&scopeOwnerId={ident}&waived=true",
            f"/api/v2/policyViolations?scopeOwnerType={owner_type}&scopeOwnerId={ident}",
            f"/api/v2/policyViolations?{owner_type}Id={ident}&type=waived",
            f"/api/v2/policyViolations?{owner_type}Id={ident}&waived=true",
            f"/api/v2/policyViolations?{owner_type}Id={ident}",
            f"/api/v2/policyViolations?applicationId={ident}&type=waived",
            f"/api/v2/policyViolations?applicationId={ident}&waived=true",
            f"/api/v2/policyViolations?applicationId={ident}",
            f"/api/v2/policyViolations?applicationPublicId={ident}&type=waived",
            f"/api/v2/policyViolations?applicationPublicId={ident}&waived=true",
            f"/api/v2/policyViolations?applicationPublicId={ident}",
            f"/api/v2/policyViolations?publicId={ident}&type=waived",
            f"/api/v2/policyViolations?publicId={ident}&waived=true",
            f"/api/v2/policyViolations?publicId={ident}",
            f"/api/v2/{owner_type}s/{ident}/policyViolations",
            f"/api/v2/policyViolations/{owner_type}/{ident}",
        ]
        candidate_endpoints.extend(base)

        for stage in stage_filters:
            candidate_endpoints.extend([
                f"/api/v2/policyViolations?ownerType={owner_type}&ownerId={ident}&stageId={stage}",
                f"/api/v2/policyViolations?ownerType={owner_type}&ownerId={ident}&stage={stage}",
                f"/api/v2/policyViolations?applicationId={ident}&stageId={stage}",
                f"/api/v2/policyViolations?applicationId={ident}&stage={stage}",
                f"/api/v2/policyViolations?publicId={ident}&stageId={stage}",
                f"/api/v2/policyViolations?publicId={ident}&stage={stage}",
            ])

        for rid in report_ids:
            candidate_endpoints.extend([
                f"/api/v2/policyViolations?ownerType={owner_type}&ownerId={ident}&reportId={rid}",
                f"/api/v2/policyViolations?applicationId={ident}&reportId={rid}",
                f"/api/v2/policyViolations?publicId={ident}&reportId={rid}",
            ])

    should_debug = (
        DEBUG_VIOLATIONS_LOOKUP
        and (
            owner_id in DEBUG_DUMP_OWNER_IDS
            or (owner_public_id and owner_public_id in DEBUG_DUMP_OWNER_IDS)
            or (owner_name and owner_name in DEBUG_DUMP_OWNER_NAMES)
        )
    )
    should_dump_payload = (
        DEBUG_DUMP_VIOLATIONS_PAYLOAD
        and (
            owner_id in DEBUG_DUMP_OWNER_IDS
            or (owner_public_id and owner_public_id in DEBUG_DUMP_OWNER_IDS)
            or (owner_name and owner_name in DEBUG_DUMP_OWNER_NAMES)
        )
    )

    for endpoint in candidate_endpoints:
        status, payload = client.get_with_status(endpoint, allowed_statuses={404})
        if should_debug:
            payload_type = type(payload).__name__ if payload is not None else "None"
            keys = list(payload.keys())[:6] if isinstance(payload, dict) else []
            print(f"    Violations probe: {status} {endpoint} payload={payload_type} keys={keys}")
        global _FIRST_VIOLATIONS_DUMP_WRITTEN
        if should_dump_payload and payload and not _FIRST_VIOLATIONS_DUMP_WRITTEN:
            debug_file = f"debug_violations_{owner_type}_{owner_id}.json"
            try:
                with open(debug_file, "w", encoding="utf-8") as f:
                    json.dump(payload, f, indent=2)
                print(f"    Debug: wrote raw violations payload to {debug_file}")
                _FIRST_VIOLATIONS_DUMP_WRITTEN = True
            except IOError as e:
                print(f"    Debug dump failed for violations payload {owner_type} {owner_id}: {e}")
        grouped = flatten_grouped_policy_violations(
            payload,
            owner_type=owner_type,
            owner_id=owner_id,
            owner_public_id=owner_public_id,
        )
        if grouped:
            return grouped

        violations = extract_list(
            payload,
            [
                "policyViolations",
                "applicationViolations",
                "organizationViolations",
                "violations",
                "items",
                "results",
            ],
        )
        if violations:
            return violations
    return []


def get_waived_violations(
    client,
    owner_type,
    owner_id,
    owner_name,
    owner_public_id=None,
    stage_filters=None,
    report_ids=None,
):
    violations = fetch_policy_violations(
        client,
        owner_type,
        owner_id,
        owner_public_id=owner_public_id,
        owner_name=owner_name,
        stage_filters=stage_filters,
        report_ids=report_ids,
    )
    if not violations:
        return []

    candidates = []
    collect_violation_like_dicts(violations, candidates)
    if not candidates:
        candidates = [unwrap_violation_record(v) for v in violations if isinstance(v, dict)]

    # Deduplicate candidates by violation-like identity.
    deduped = []
    seen = set()
    for c in candidates:
        key = (
            c.get("id")
            or c.get("policyViolationId")
            or c.get("violationId")
            or c.get("policyWaiverId")
            or f"{c.get('policyId','')}|{c.get('associatedPackageUrl','')}|{c.get('vulnerabilityId','')}"
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(c)

    rows = []
    waived_candidates = [c for c in deduped if is_waived_violation(c)]
    active_candidates = waived_candidates if waived_candidates else deduped
    for unwrapped in active_candidates:
        if not is_waived_violation(unwrapped):
            # Some endpoints already apply waived=true but may not expose a waived flag per record.
            pass
        violation_id = extract_violation_id(unwrapped)
        violation = get_policy_violation_details(client, violation_id) if violation_id else unwrapped
        effective = violation or unwrapped
        applicable_waivers = get_applicable_waivers(client, violation_id) if violation_id else []
        primary_waiver = applicable_waivers[0] if applicable_waivers else {}
        policy_id = (
            effective.get("policyId")
            or (effective.get("policy") or {}).get("id")
            or unwrapped.get("policyId")
            or (unwrapped.get("policy") or {}).get("id")
        )
        policy = get_policy_details(client, policy_id)
        auto_status = is_auto_waived(client, violation_id) if violation_id else "Unknown"

        rows.append({
            "Scope Type": owner_type.capitalize(),
            "Scope Name": owner_name,
            "Waiver ID": (
                primary_waiver.get("policyWaiverId")
                or primary_waiver.get("waiverId")
                or primary_waiver.get("id")
                or effective.get("policyWaiverId")
                or effective.get("waiverId")
                or effective.get("id")
                or ""
            ),
            "Policy ID": policy_id or "",
            "Policy Name": (
                effective.get("policyName")
                or (effective.get("policy") or {}).get("name")
                or (policy or {}).get("name")
                or ""
            ),
            "Threat Level": (
                effective.get("threatLevel")
                or (effective.get("policy") or {}).get("threatLevel")
                or (policy or {}).get("threatLevel")
                or ""
            ),
            "Constraint Name": (
                effective.get("constraintName")
                or ((effective.get("constraint") or {}).get("name") if isinstance(effective.get("constraint"), dict) else None)
                or ((policy or {}).get("constraint") or {}).get("name")
                or ""
            ),
            "Component": extract_component_name(effective, effective),
            "Package URL": (
                effective.get("associatedPackageUrl")
                or effective.get("packageUrl")
                or (effective.get("componentIdentifier") or {}).get("packageUrl")
                or ""
            ),
            "Vulnerability ID": effective.get("vulnerabilityId") or "",
            "Policy Violation ID": violation_id or "",
            "Comment": (
                primary_waiver.get("comment")
                or effective.get("comment")
                or effective.get("reasonText")
                or effective.get("reason")
                or effective.get("notes")
                or ""
            ),
            "Created By": (
                primary_waiver.get("creatorName")
                or primary_waiver.get("creatorId")
                or effective.get("creatorName")
                or effective.get("creatorId")
                or effective.get("ownerName")
                or effective.get("createdBy")
                or ""
            ),
            "Expiry Time": (
                primary_waiver.get("expiryTime")
                or primary_waiver.get("expiresAt")
                or primary_waiver.get("expirationTime")
                or effective.get("expiryTime")
                or effective.get("expiresAt")
                or effective.get("expirationTime")
                or ""
            ),
            "Created Time": effective.get("createTime") or "",
            "Matcher Strategy": effective.get("matcherStrategy") or "",
                "Auto-Waived": auto_status,
            })
    if not rows:
        return []
    return rows


def fetch_applications_for_org(client, org_id):
    """
    Fetch applications for an org with endpoint/shape fallbacks.
    """
    candidate_endpoints = [
        f"/api/v2/applications?organizationId={org_id}",
        "/api/v2/applications",
    ]
    for endpoint in candidate_endpoints:
        payload = client.get(endpoint)
        apps = extract_list(payload, ["applications", "items", "results"])
        if not apps:
            continue
        filtered = []
        for app in apps:
            app_org_id = (
                app.get("organizationId")
                or (app.get("organization") or {}).get("id")
                or (app.get("organization") or {}).get("publicId")
            )
            if endpoint.endswith(org_id) or app_org_id == org_id:
                filtered.append(app)
        if endpoint.endswith(org_id):
            return apps
        if filtered:
            return filtered
    return []


def fetch_child_organizations(client, org_id, org_details):
    """
    Fetch child orgs with endpoint/shape fallbacks.
    """
    children = org_details.get("childOrganizations", [])
    if isinstance(children, list) and children:
        return children

    payload = client.get(f"/api/v2/organizations/{org_id}/organizations", allowed_statuses={404})
    return extract_list(payload, ["organizations", "items", "results"])

def get_waivers(client, owner_type, owner_id, owner_name):
    """
    Fetches waivers for a specific organization or application.
    """
    candidate_endpoints = [
        f"/api/v2/policyWaivers/{owner_type}/{owner_id}",
        f"/api/v2/policyWaivers/{owner_type}s/{owner_id}",
        f"/api/v2/{owner_type}s/{owner_id}/policyWaivers",
    ]
    waivers = []
    for endpoint in candidate_endpoints:
        waiver_data = client.get(endpoint, allowed_statuses={404})
        waivers = extract_list(waiver_data, ["policyWaivers", "waivers", "items", "results"])
        if waivers:
            break
    global _FIRST_DUMP_WRITTEN
    should_dump = owner_id in DEBUG_DUMP_OWNER_IDS or owner_name in DEBUG_DUMP_OWNER_NAMES
    if DEBUG_DUMP_FIRST_NON_EMPTY and waivers and not _FIRST_DUMP_WRITTEN:
        should_dump = True
    if should_dump and waivers:
        debug_file = f"debug_waivers_{owner_type}_{owner_id}.json"
        try:
            with open(debug_file, "w", encoding="utf-8") as f:
                json.dump(waivers[:5], f, indent=2)
            print(f"    Debug: wrote first 5 raw waivers to {debug_file}")
            _FIRST_DUMP_WRITTEN = True
        except IOError as e:
            print(f"    Debug dump failed for {owner_type} {owner_id}: {e}")

    results = []
    no_violation_ids = 0
    policy_ids_seen = set()
    policy_ids_resolved = set()
    for w in waivers:
        violation_ids = extract_violation_ids(w)
        if not violation_ids:
            violation_ids = [None]
            no_violation_ids += 1

        for violation_id in violation_ids:
            violation = get_policy_violation_details(client, violation_id) if violation_id else None
            auto_status = resolve_auto_status(client, w, violation_id)
            policy_id = (
                w.get("policyId")
                or (w.get("policy") or {}).get("id")
                or (violation or {}).get("policyId")
                or ((violation or {}).get("policy") or {}).get("id")
            )
            policy = get_policy_details(client, policy_id)
            if isinstance(policy_id, str) and policy_id:
                policy_ids_seen.add(policy_id)
                if policy:
                    policy_ids_resolved.add(policy_id)

            waiver_id_fallbacks = _recursive_scalar_candidates(
                w,
                [("waiver", "id"), ("policy", "waiver", "id")],
            )
            policy_name_fallbacks = _recursive_scalar_candidates(
                w,
                [("policy", "name")],
            ) + _recursive_scalar_candidates(
                violation,
                [("policy", "name")],
            )
            threat_level_fallbacks = _recursive_scalar_candidates(
                w,
                [("threat", "level"), ("threat",)],
            ) + _recursive_scalar_candidates(
                violation,
                [("threat", "level"), ("threat",)],
            )
            constraint_name_fallbacks = _recursive_scalar_candidates(
                w,
                [("constraint", "name"), ("constraint",)],
            ) + _recursive_scalar_candidates(
                violation,
                [("constraint", "name"), ("constraint",)],
            )
            comment_fallbacks = _recursive_scalar_candidates(
                w,
                [("comment",), ("reason",), ("note",), ("justification",)],
            )
            created_by_fallbacks = _recursive_scalar_candidates(
                w,
                [("owner", "name"), ("created", "by"), ("creator",), ("user",)],
            )
            expiry_fallbacks = _recursive_scalar_candidates(
                w,
                [("expiry",), ("expires",), ("expiration",)],
            )

            results.append({
                "Scope Type": owner_type.capitalize(),
                "Scope Name": owner_name,
                "Waiver ID": (
                    w.get('id')
                    or w.get('waiverId')
                    or w.get('policyWaiverId')
                    or _first_non_empty_scalar(waiver_id_fallbacks)
                ),
                "Policy ID": policy_id or "",
                "Policy Name": (
                    w.get('policyName')
                    or (w.get('policy') or {}).get('name')
                    or (violation or {}).get('policyName')
                    or ((violation or {}).get('policy') or {}).get('name')
                    or (policy or {}).get('name')
                    or _first_non_empty_scalar(policy_name_fallbacks)
                ),
                "Threat Level": (
                    w.get('threatLevel')
                    or (w.get('policyThreatLevel'))
                    or (violation or {}).get('threatLevel')
                    or ((violation or {}).get('policy') or {}).get('threatLevel')
                    or (policy or {}).get('threatLevel')
                    or _first_non_empty_scalar(threat_level_fallbacks)
                ),
                "Constraint Name": (
                    w.get('constraintName')
                    or ((w.get('constraint') or {}).get('name') if isinstance(w.get('constraint'), dict) else None)
                    or (violation or {}).get('constraintName')
                    or ((violation or {}).get('constraint') or {}).get('name')
                    or ((policy or {}).get('constraint') or {}).get('name')
                    or _first_non_empty_scalar(constraint_name_fallbacks)
                ),
                "Component": extract_component_name(w, violation),
                "Package URL": w.get("associatedPackageUrl") or w.get("packageUrl") or "",
                "Vulnerability ID": w.get("vulnerabilityId") or "",
                "Policy Violation ID": violation_id or "",
                "Comment": (
                    w.get('comment')
                    or w.get('reason')
                    or w.get('notes')
                    or w.get('reasonText')
                    or _first_non_empty_scalar(comment_fallbacks)
                ),
                "Created By": (
                    w.get('ownerName')
                    or w.get('createdBy')
                    or w.get('creatorName')
                    or w.get('creatorId')
                    or ((w.get('owner') or {}).get('name') if isinstance(w.get('owner'), dict) else None)
                    or _first_non_empty_scalar(created_by_fallbacks)
                ),
                "Expiry Time": (
                    w.get('expiryTime')
                    or w.get('expiresAt')
                    or w.get('expirationTime')
                    or _first_non_empty_scalar(expiry_fallbacks)
                ),
                "Created Time": w.get("createTime") or "",
                "Matcher Strategy": w.get("matcherStrategy") or "",
                "Auto-Waived": auto_status,
            })
    if waivers and no_violation_ids == len(waivers):
        print(
            f"    Note: {owner_type} {owner_id} waivers have no violation IDs in API response; "
            "component/policy fields may be unavailable from waiver endpoints."
        )
    if (
        DEBUG_POLICY_ENRICHMENT
        and owner_type == "organization"
        and owner_id == ROOT_ORG_ID
        and policy_ids_seen
    ):
        print(
            f"    Policy enrichment (Root Org): resolved {len(policy_ids_resolved)}/{len(policy_ids_seen)} policy IDs."
        )
        unresolved = sorted(policy_ids_seen - policy_ids_resolved)
        if unresolved:
            print(f"    Unresolved policy IDs sample: {', '.join(unresolved[:5])}")
    return results

def process_hierarchy(client, org_id):
    """
    Recursively crawls organizations and applications to collect all waivers.
    """
    all_results = []
    
    # 1. Get current Organization details
    org_details = client.get(f"/api/v2/organizations/{org_id}")
    if not org_details:
        return []
    
    org_name = org_details.get('name', 'Unknown')
    print(f"Processing Org: {org_name}...")

    # 2. Get waived violations (preferred), fallback to waivers if needed
    if USE_POLICY_VIOLATIONS_FOR_AUTO:
        org_rows = get_waived_violations(client, "organization", org_id, org_name, owner_public_id=org_details.get("publicId"))
        if org_rows:
            print(f"  Org waived violations found: {len(org_rows)}")
        else:
            print("  Org waived violations not available; falling back to waiver endpoint.")
            org_rows = get_waivers(client, "organization", org_id, org_name)
    else:
        org_rows = get_waivers(client, "organization", org_id, org_name)
    print(f"  Org rows exported: {len(org_rows)}")
    all_results.extend(org_rows)

    # 3. Get Applications in this Org and their waivers
    apps = fetch_applications_for_org(client, org_id)
    print(f"  Applications discovered: {len(apps)}")
    global _APPS_PROCESSED
    for app in apps:
        if DEBUG_MAX_APPS_TO_PROCESS is not None and _APPS_PROCESSED >= DEBUG_MAX_APPS_TO_PROCESS:
            print(f"  App processing limit reached ({DEBUG_MAX_APPS_TO_PROCESS}); skipping remaining apps.")
            break
        app_name = app.get('name', 'Unknown App')
        app_id = app.get('id')
        if not app_id:
            continue
        _APPS_PROCESSED += 1
        print(f"  Fetching rows for App: {app_name}...")
        app_scope_name = f"{org_name} > {app_name}"
        app_rows = []
        report_entries = fetch_app_report_entries(client, app_id, app.get("publicId"))
        app_stage_filters = []
        app_report_ids = []
        if report_entries:
            sorted_entries = sorted(report_entries, key=_report_item_sort_key, reverse=True)
            app_stage_filters = [
                e.get("stage")
                for e in sorted_entries
                if isinstance(e.get("stage"), str) and e.get("stage")
            ]
            app_report_ids = [
                extract_report_id_from_item(e)
                for e in sorted_entries
                if extract_report_id_from_item(e)
            ]
            if DEBUG_REPORT_LOOKUP and (
                app_id in DEBUG_DUMP_OWNER_IDS
                or (app.get("publicId") and app.get("publicId") in DEBUG_DUMP_OWNER_IDS)
                or app_scope_name in DEBUG_DUMP_OWNER_NAMES
            ):
                print(f"    Report entry stages: {app_stage_filters[:5]}")
                print(f"    Report entry ids: {app_report_ids[:5]}")
        if USE_REPORT_BASED_APP_VIOLATIONS:
            app_rows = get_waived_violations_from_app_policy_report(
                client,
                app_id,
                app.get("publicId"),
                app_scope_name,
            )
            if app_rows:
                print(f"    App policy-report waived violations found: {len(app_rows)}")
        if not app_rows and USE_REPORT_BASED_APP_VIOLATIONS:
            app_rows = get_waived_violations_from_app_report(
                client,
                app_id,
                app.get("publicId"),
                app_scope_name,
            )
            if app_rows:
                print(f"    App report waived violations found: {len(app_rows)}")
        if not app_rows and USE_POLICY_VIOLATIONS_FOR_AUTO:
            app_rows = get_waived_violations(
                client,
                "application",
                app_id,
                app_scope_name,
                owner_public_id=app.get("publicId"),
                stage_filters=app_stage_filters,
                report_ids=app_report_ids,
            )
            if app_rows:
                print(f"    App policy-violations waived rows found: {len(app_rows)}")
        if not app_rows:
            app_rows = get_waivers(client, "application", app_id, app_scope_name)
        all_results.extend(app_rows)

    # 4. Recursively process child organizations
    child_orgs = fetch_child_organizations(client, org_id, org_details)
    print(f"  Child orgs discovered: {len(child_orgs)}")
    for child in child_orgs:
        child_id = child.get('id') if isinstance(child, dict) else child
        if not child_id:
            continue
        all_results.extend(process_hierarchy(client, child_id))

    return all_results

def main():
    print("--- Sonatype IQ Bulk Waiver Export Started ---")
    client = IQClient(IQ_SERVER_URL, USERNAME, PASSWORD)
    
    # Start recursive collection
    final_data = process_hierarchy(client, ROOT_ORG_ID)
    
    if not final_data:
        print("No waivers found or error in communication.")
        return

    # Write to CSV (stable schema across mixed row sources)
    keys = [
        "Scope Type",
        "Scope Name",
        "Waiver ID",
        "Policy ID",
        "Policy Name",
        "Threat Level",
        "Constraint Name",
        "Component",
        "Package URL",
        "Vulnerability ID",
        "Policy Violation ID",
        "Comment",
        "Created By",
        "Expiry Time",
        "Created Time",
        "Matcher Strategy",
        "Auto-Waived",
    ]
    try:
        with open(OUTPUT_FILE, 'w', newline='', encoding='utf-8') as f:
            dict_writer = csv.DictWriter(f, fieldnames=keys)
            dict_writer.writeheader()
            dict_writer.writerows(final_data)
        print(f"\nSuccess! Exported {len(final_data)} waivers to {OUTPUT_FILE}")
    except IOError as e:
        print(f"Error writing CSV: {e}")

if __name__ == "__main__":
    main()
