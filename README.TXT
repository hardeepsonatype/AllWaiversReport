SONATYPE BULK WAIVER EXPORTER
=============================

Overview
--------
This application exports Sonatype IQ waiver data to CSV.
It traverses the org/application hierarchy, collects waiver-related data, and
attempts to classify waived violations as:

- Yes (Auto)
- No (Manual)
- Unknown

Primary script:
- sonatype_waiver_export.py

Primary output:
- sonatype_all_waivers.csv


Requirements
------------
- Python 3.8+ (recommended)
- Python package: requests
- Network access from the script host to Sonatype IQ Server
- Valid IQ username/password with access to org/app/report APIs

Install dependency:
- pip install requests


Configuration
-------------
Edit the config block at the top of sonatype_waiver_export.py:

- IQ_SERVER_URL
- USERNAME
- PASSWORD
- ROOT_ORG_ID
- OUTPUT_FILE

Useful debug/performance flags:
- DEBUG_MAX_APPS_TO_PROCESS = 20
  Set to None for full run.
- DEBUG_DUMP_OWNER_IDS
  Add app/org ID values to target debug output.
- DEBUG_REPORT_LOOKUP / DEBUG_VIOLATIONS_LOOKUP
  Enable endpoint probe logs.
- DEBUG_POLICY_ENRICHMENT
  Shows Root Org policy metadata enrichment coverage.


How It Works
------------
1. Organization scope:
   - Attempts org-level policy-violation data.
   - If unavailable, falls back to org waiver endpoint:
     /api/v2/policyWaivers/organization/{orgId} (plus compatible variants)

2. Application scope:
   - Uses report policy endpoint first:
     /api/v2/applications/{publicId_or_id}/reports/{reportId}/policy
   - Reads components[].violations[] and keeps waived=true rows.
   - Uses waivedWithAutoWaiver to choose endpoint:
     - true  -> /api/v2/policyViolations/{policyViolationId}/applicableAutoWaiver
     - false -> /api/v2/policyViolations/{policyViolationId}/applicableWaivers
   - Additional fallbacks exist for policy-violations and waiver endpoints.

3. CSV export:
   - Writes normalized rows with policy/component/waiver metadata and status.


Run
---
From project directory:

- python sonatype_waiver_export.py

You should see progress logs for org/app traversal and enrichment attempts.


CSV Columns
-----------
- Scope Type
- Scope Name
- Waiver ID
- Policy ID
- Policy Name
- Threat Level
- Constraint Name
- Component
- Package URL
- Vulnerability ID
- Policy Violation ID
- Comment
- Created By
- Expiry Time
- Created Time
- Matcher Strategy
- Auto-Waived


Notes on Missing Fields
-----------------------
Some Sonatype endpoints (especially org-level waiver endpoints) do not always
return policyViolationId or full policy metadata. In those cases:

- Policy Violation ID may be blank
- Auto-Waived may be Unknown
- Policy Name / Threat Level / Constraint Name may be blank unless policy
  metadata can be enriched from policy endpoints/listing

This is an API data-availability limitation, not only a CSV formatting issue.


Troubleshooting
---------------
1. "No waivers found" or very few rows:
   - Verify ROOT_ORG_ID and credentials.
   - Start with DEBUG_MAX_APPS_TO_PROCESS = 20.

2. Auto-Waived stays Unknown:
   - Check if Policy Violation ID is populated.
   - If missing from API responses, auto/manual cannot be classified reliably.

3. Root Organization rows missing policy fields:
   - Review console message:
     "Policy enrichment (Root Org): resolved X/Y policy IDs."
   - If Y > X, some policy IDs are not resolvable via accessible policy APIs.

4. Too much debug noise:
   - Set DEBUG_REPORT_LOOKUP = False
   - Set DEBUG_VIOLATIONS_LOOKUP = False
   - Clear DEBUG_DUMP_OWNER_IDS / DEBUG_DUMP_OWNER_NAMES


Generated Debug Files
---------------------
Depending on flags, script may create:

- debug_waivers_organization_<id>.json
- debug_violations_application_<id>.json
- debug_report_payload_application_<id>.json

These help map payload shapes for your specific IQ version.

