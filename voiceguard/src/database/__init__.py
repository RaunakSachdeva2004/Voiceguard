"""PostgreSQL persistence layer for VoiceGuard."""

from src.database.base import Base
from src.database.connection import (
    DatabaseUnavailableError,
    check_database_health,
    create_db_engine,
    get_db_session,
    get_engine,
    get_session_factory,
    mask_database_url,
    reset_engine,
    session_scope,
)
from src.database.models import (
    AgentModel,
    AuditRecordModel,
    ConversationModel,
    EvaluationModel,
    FindingModel,
    InvariantResultModel,
    UniqueIncidentModel,
)
from src.database.repositories import (
    AuditRepository,
    ConversationRepository,
    DuplicateConversationError,
    EvaluationRepository,
    FindingRepository,
)

__all__ = [
    "AgentModel",
    "AuditRecordModel",
    "AuditRepository",
    "Base",
    "ConversationModel",
    "ConversationRepository",
    "DatabaseUnavailableError",
    "DuplicateConversationError",
    "EvaluationModel",
    "EvaluationRepository",
    "FindingModel",
    "FindingRepository",
    "InvariantResultModel",
    "UniqueIncidentModel",
    "check_database_health",
    "create_db_engine",
    "get_db_session",
    "get_engine",
    "get_session_factory",
    "mask_database_url",
    "reset_engine",
    "session_scope",
]
