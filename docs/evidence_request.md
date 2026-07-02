# Standard evidence request

## Query exports (CSV)

Ask the client to run each query with a sufficiently privileged role
(typically ACCOUNTADMIN or a read-only audit role with the necessary
IMPORTED PRIVILEGES on the SNOWFLAKE database), export the results as CSV
**with headers**, and name the files exactly as below. Snowsight's
"Download results" button produces a compatible export; header case does not
matter.

| # | Query | Filename |
|---|---|---|
| 1 | `SHOW ROLES;` | `show_roles.csv` |
| 2 | `SHOW MASKING POLICIES IN ACCOUNT;` | `show_masking_policies.csv` |
| 3 | `SHOW NETWORK POLICIES;` | `show_network_policies.csv` |
| 4 | `SHOW ROW ACCESS POLICIES IN ACCOUNT;` | `show_row_access_policies.csv` |
| 5 | `SHOW DATABASES;` | `show_databases.csv` |
| 6 | `SHOW REPLICATION ACCOUNTS;` | `show_replication_accounts.csv` |
| 7 | `SHOW STORAGE INTEGRATIONS;` | `show_storage_integrations.csv` |
| 8 | `SHOW WAREHOUSES;` | `show_warehouses.csv` |
| 9 | `SHOW RESOURCE MONITORS;` | `show_resource_monitors.csv` |
| 10 | `SHOW PARAMETERS IN ACCOUNT;` | `show_parameters_account.csv` |
| 11 | `SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_ROLES WHERE DELETED_ON IS NULL;` | `grants_to_roles.csv` |
| 12 | `SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS WHERE DELETED_ON IS NULL;` | `grants_to_users.csv` |

Notes:

- For `SHOW` commands, results come from metadata and reflect the moment of
  execution; ask the client to run the full set in one sitting and note the
  date/time and executing role.
- The `WHERE DELETED_ON IS NULL` filter keeps the grant exports to active
  grants; the ingest also tolerates unfiltered exports (soft-deleted rows are
  excluded in the checks).
- An empty result set (header-only CSV) is valid evidence — e.g. an account
  with no row access policies — and is treated as such, not as missing.
- Place the files in `evidence/client/` and run `sfaudit inventory` first so
  the hashes are recorded before analysis.

## Expanded evidence (requested when the scope requires it)

The baseline set intentionally excludes user-level and object-level detail.
The work program's manual procedures call for these when in scope:

- `SHOW USERS;` — default roles, disabled state, auth types (IAM controls).
- `SHOW SECURITY INTEGRATIONS;` — SSO/SCIM/OAuth configuration.
- `DESC NETWORK POLICY <name>;` for each policy — actual CIDR lists.
- `DESC STORAGE INTEGRATION <name>;` for each integration — allowed locations.
- `SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.POLICY_REFERENCES;` — masking/row
  policy attachment coverage.

## Non-standard documentation

Typically requested alongside the query exports; interpreted with the
`review_document` AI prompt and always reviewed by the auditor:

- Applicable corporate policies (security, data classification, retention)
- Standard operating procedures for platform administration
- Incident response playbooks
- Multi-account and data architecture diagrams
- Data governance charter / ownership matrix
