"""Evidence ingest and inventory.

Evidence is expected as CSV exports of standard Snowflake queries (e.g. from
Snowsight's "Download results" button). Each expected artifact is registered
in :data:`ARTIFACTS` with:

* a stable key used by checks (e.g. ``show_roles``),
* the source query the client was asked to run,
* one or more default filenames to look for in the evidence directory,
* a small set of "signature" columns used to sanity-check that the right
  file was provided.

Parsing rules are deliberately conservative and transparent:

* files are read with the standard library ``csv`` module -- no inference,
  no type coercion beyond ``str``;
* header names are normalized to lowercase with surrounding whitespace and
  BOM characters stripped, so exports from Snowsight, SnowSQL, or the classic
  console all load the same way;
* rows are returned as ordered ``dict`` objects keyed by normalized header.

The :class:`EvidenceStore` also produces a SHA-256 inventory of every file in
the evidence directory so workpapers can document exactly which inputs were
analyzed (basic chain of custody).
"""

from __future__ import annotations

import csv
import hashlib
import io
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


@dataclass(frozen=True)
class ArtifactSpec:
    """Description of one expected evidence artifact."""

    key: str
    source_query: str
    filenames: tuple[str, ...]
    signature_columns: tuple[str, ...]
    description: str


#: Registry of the standard evidence request. Keys are referenced by checks.
ARTIFACTS: dict[str, ArtifactSpec] = {
    spec.key: spec
    for spec in [
        ArtifactSpec(
            key="show_roles",
            source_query="SHOW ROLES;",
            filenames=("show_roles.csv",),
            signature_columns=("name", "assigned_to_users", "granted_to_roles"),
            description="All roles in the account, with assignment counts.",
        ),
        ArtifactSpec(
            key="show_masking_policies",
            source_query="SHOW MASKING POLICIES IN ACCOUNT;",
            filenames=("show_masking_policies.csv",),
            signature_columns=("name", "database_name", "schema_name"),
            description="Dynamic data masking policies defined in the account.",
        ),
        ArtifactSpec(
            key="show_network_policies",
            source_query="SHOW NETWORK POLICIES;",
            filenames=("show_network_policies.csv",),
            signature_columns=("name", "entries_in_allowed_ip_list"),
            description="Network policies (IP allow/block lists).",
        ),
        ArtifactSpec(
            key="show_row_access_policies",
            source_query="SHOW ROW ACCESS POLICIES IN ACCOUNT;",
            filenames=("show_row_access_policies.csv",),
            signature_columns=("name", "database_name", "schema_name"),
            description="Row access policies defined in the account.",
        ),
        ArtifactSpec(
            key="show_databases",
            source_query="SHOW DATABASES;",
            filenames=("show_databases.csv",),
            signature_columns=("name", "retention_time"),
            description="Databases, including Time Travel retention and share origin.",
        ),
        ArtifactSpec(
            key="show_replication_accounts",
            source_query="SHOW REPLICATION ACCOUNTS;",
            filenames=("show_replication_accounts.csv",),
            signature_columns=("account_name",),
            description="Accounts enabled for replication with this account.",
        ),
        ArtifactSpec(
            key="show_storage_integrations",
            source_query="SHOW STORAGE INTEGRATIONS;",
            filenames=("show_storage_integrations.csv",),
            signature_columns=("name", "enabled"),
            description="External storage integrations.",
        ),
        ArtifactSpec(
            key="show_warehouses",
            source_query="SHOW WAREHOUSES;",
            filenames=("show_warehouses.csv",),
            signature_columns=("name", "auto_suspend", "auto_resume"),
            description="Virtual warehouses and their suspend/resume settings.",
        ),
        ArtifactSpec(
            key="show_resource_monitors",
            source_query="SHOW RESOURCE MONITORS;",
            filenames=("show_resource_monitors.csv",),
            signature_columns=("name", "credit_quota"),
            description="Resource monitors and credit quotas.",
        ),
        ArtifactSpec(
            key="show_parameters_account",
            source_query="SHOW PARAMETERS IN ACCOUNT;",
            filenames=("show_parameters_account.csv", "show_parameters.csv"),
            signature_columns=("key", "value", "level"),
            description="Account-level parameter settings.",
        ),
        ArtifactSpec(
            key="grants_to_roles",
            source_query=(
                "SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_ROLES "
                "WHERE DELETED_ON IS NULL;"
            ),
            filenames=("grants_to_roles.csv",),
            signature_columns=("privilege", "granted_on", "grantee_name"),
            description="Privileges and roles granted to roles (ACCOUNT_USAGE).",
        ),
        ArtifactSpec(
            key="grants_to_users",
            source_query=(
                "SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS "
                "WHERE DELETED_ON IS NULL;"
            ),
            filenames=("grants_to_users.csv",),
            signature_columns=("role", "grantee_name"),
            description="Roles granted to users (ACCOUNT_USAGE).",
        ),
    ]
}


def normalize_header(name: str) -> str:
    """Normalize a CSV header: strip BOM/whitespace/quotes, lowercase."""
    return name.replace("﻿", "").strip().strip('"').lower()


def load_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    """Read a CSV file into (normalized header, list of row dicts).

    Values are kept as raw strings; absent cells become "". A header-only
    file is a legitimate empty result set (header, []) -- e.g. an account
    with no row access policies -- and is distinct from a file with no
    header at all ([], [])."""
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        try:
            raw_header = next(reader)
        except StopIteration:
            return [], []
        header = [normalize_header(h) for h in raw_header]
        rows = []
        for raw_row in reader:
            row = {header[i]: (raw_row[i] if i < len(raw_row) else "") for i in range(len(header))}
            rows.append(row)
        return header, rows


@dataclass
class EvidenceFile:
    """One file found in the evidence directory, with its SHA-256 digest."""

    path: Path
    sha256: str
    size_bytes: int
    modified_utc: str
    artifact_key: str | None = None  # populated when matched to a registered artifact


@dataclass
class EvidenceStore:
    """Loads registered artifacts from an evidence directory.

    Missing or malformed artifacts are recorded in ``problems`` rather than
    raising, so a partial evidence set still produces a report -- checks that
    depend on a missing artifact return NOT_TESTED with an explanation.
    """

    root: Path
    tables: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    files: dict[str, Path] = field(default_factory=dict)  # artifact key -> file used
    problems: dict[str, str] = field(default_factory=dict)  # artifact key -> reason

    @classmethod
    def load(cls, root: Path | str) -> "EvidenceStore":
        root = Path(root)
        store = cls(root=root)
        for spec in ARTIFACTS.values():
            path = _find_artifact_file(root, spec)
            if path is None:
                store.problems[spec.key] = (
                    f"file not found (looked for {', '.join(spec.filenames)})"
                )
                continue
            header, rows = load_csv(path)
            if not header:
                store.problems[spec.key] = f"{path.name} is empty (no header row)"
                continue
            missing = [c for c in spec.signature_columns if c not in header]
            if missing:
                store.problems[spec.key] = (
                    f"{path.name} is missing expected column(s): {', '.join(missing)} "
                    f"-- confirm it is the output of `{spec.source_query}`"
                )
                continue
            store.tables[spec.key] = rows
            store.files[spec.key] = path
        return store

    def has(self, key: str) -> bool:
        return key in self.tables

    def rows(self, key: str) -> list[dict[str, str]]:
        return self.tables.get(key, [])

    def source_name(self, key: str) -> str:
        """Filename to cite in findings for the given artifact."""
        path = self.files.get(key)
        return path.name if path else ARTIFACTS[key].filenames[0]

    # -- account parameters convenience -----------------------------------

    def parameter(self, name: str) -> dict[str, str] | None:
        """Return the row for one account parameter (case-insensitive), if present."""
        for row in self.rows("show_parameters_account"):
            if row.get("key", "").strip().upper() == name.upper():
                return row
        return None

    # -- inventory / chain of custody --------------------------------------

    def inventory(self) -> list[EvidenceFile]:
        """SHA-256 inventory of every regular file under the evidence root."""
        path_to_key = {p.resolve(): k for k, p in self.files.items()}
        records = []
        for path in sorted(self.root.rglob("*")):
            if not path.is_file() or path.name == ".gitkeep":
                continue
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            stat = path.stat()
            records.append(
                EvidenceFile(
                    path=path,
                    sha256=digest,
                    size_bytes=stat.st_size,
                    modified_utc=datetime.fromtimestamp(
                        stat.st_mtime, tz=timezone.utc
                    ).strftime("%Y-%m-%d %H:%M:%S UTC"),
                    artifact_key=path_to_key.get(path.resolve()),
                )
            )
        return records

    def inventory_csv(self) -> str:
        """Render the inventory as CSV text for the workpapers."""
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["file", "artifact", "sha256", "size_bytes", "modified_utc"])
        for record in self.inventory():
            writer.writerow(
                [
                    str(record.path.relative_to(self.root)),
                    record.artifact_key or "",
                    record.sha256,
                    record.size_bytes,
                    record.modified_utc,
                ]
            )
        return buffer.getvalue()


def _find_artifact_file(root: Path, spec: ArtifactSpec) -> Path | None:
    """Locate an artifact file by its default filenames (case-insensitive)."""
    lowered = {name.lower() for name in spec.filenames}
    for path in sorted(root.iterdir()) if root.is_dir() else []:
        if path.is_file() and path.name.lower() in lowered:
            return path
    return None
