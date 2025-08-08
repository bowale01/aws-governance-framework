"""
AWS Governance Framework

A comprehensive framework for AWS governance, compliance, and security automation.
Implements GDPR, SOC 2, and ISO 27001 controls with Infrastructure as Code.
"""

__version__ = "1.0.0"
__author__ = "AWS Governance Team"
__email__ = "governance@example.com"

# Core modules
from .governance import data_discovery
from .compliance import gdpr_assessment

__all__ = [
    "data_discovery",
    "gdpr_assessment",
]
