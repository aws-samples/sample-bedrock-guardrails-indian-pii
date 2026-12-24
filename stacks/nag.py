"""Helpers for documented cdk-nag acknowledgments (suppressions).

cdk-nag 3 uses the AWS CDK ``Validations`` API. A rule that reports findings, such as
``AwsSolutions-IAM5``, must be acknowledged finding by finding, for example
``AwsSolutions-IAM5[Resource::*]``. Each acknowledgment carries a written reason.
"""

from __future__ import annotations

import aws_cdk as cdk
from constructs import IConstruct


def acknowledge(construct: IConstruct, rule_id: str, reason: str) -> None:
    """Acknowledge ``rule_id`` on ``construct`` and its children."""
    full_id = rule_id if "::" in rule_id.split("[")[0] else f"AwsSolutions::{rule_id}"
    cdk.Validations.of(construct).acknowledge(cdk.Acknowledgment(id=full_id, reason=reason))


def acknowledge_findings(construct: IConstruct, rule: str, findings: list[str], reason: str) -> None:
    """Acknowledge each ``rule[finding]`` on ``construct``."""
    for finding in findings:
        acknowledge(construct, f"{rule}[{finding}]", reason)


def nag_region(stack: cdk.Stack) -> str:
    """Return the Region as cdk-nag renders it in findings."""
    return "<AWS::Region>" if cdk.Token.is_unresolved(stack.region) else stack.region


def nag_account(stack: cdk.Stack) -> str:
    """Return the account as cdk-nag renders it in findings."""
    return "<AWS::AccountId>" if cdk.Token.is_unresolved(stack.account) else stack.account
