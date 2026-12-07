"""skill-auditor: static, pre-install security auditing for AI agent skills."""

from .scanner import AuditResult, Finding, audit_target

__version__ = "0.1.0"
__all__ = ["AuditResult", "Finding", "audit_target", "__version__"]
