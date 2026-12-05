from enum import StrEnum

from backend.app.security.authorization import AccessDenied


class SourceAction(StrEnum):
    REGISTERED = "source.registered"
    CREDENTIAL_ROTATED = "source.credential.rotated"
    REVOKED = "source.revoked"
    GRANT_CHANGED = "source.grant.changed"
    CATALOG_PUBLISHED = "source.catalog.published"
    COLUMNS_CHANGED = "source.columns.changed"
    CATALOG_READ = "source.catalog.read"
    CREDENTIAL_RESOLVED = "source.credential.resolved"
    METRIC_DRAFTED = "source.metric.drafted"
    METRIC_APPROVED = "source.metric.approved"
    METRIC_READ = "source.metric.read"
    METRIC_PLANNED = "source.metric.planned"


class SourceScope(StrEnum):
    CATALOG_READ = "catalog.read"
    QUERY_EXECUTE = "query.execute"


class SourceUnavailable(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Source is unavailable.")


class SourceConflict(Exception):
    pass
