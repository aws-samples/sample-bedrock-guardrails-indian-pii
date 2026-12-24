"""GuardrailStack: the Amazon Bedrock guardrail, its KMS key, and a numbered version.

L1 property names confirmed against aws-cdk-lib 2.274.0 (Python):
- CfnGuardrail: blocked_input_messaging, blocked_outputs_messaging, name, kms_key_arn,
  sensitive_information_policy_config, cross_region_config, content_policy_config,
  topic_policy_config, word_policy_config, contextual_grounding_policy_config,
  automated_reasoning_policy_config, description, tags
- SensitiveInformationPolicyConfigProperty: pii_entities_config, regexes_config
- PiiEntityConfigProperty: action, type, input_action, input_enabled, output_action,
  output_enabled
- RegexConfigProperty: action, name, pattern, description, input_action, input_enabled,
  output_action, output_enabled
- CfnGuardrailVersion: guardrail_identifier, description (attr_version)
"""

from __future__ import annotations

import hashlib
import json

from aws_cdk import CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_bedrock as bedrock
from aws_cdk import aws_kms as kms
from constructs import Construct

from stacks.config_loader import AppConfig

BLOCKED_INPUT = "This request can't be processed."
BLOCKED_OUTPUT = "This response can't be shown."
MASK = {
    "action": "ANONYMIZE",
    "input_enabled": True,
    "input_action": "ANONYMIZE",
    "output_enabled": True,
    "output_action": "ANONYMIZE",
}


def sensitive_information_policy(config: AppConfig) -> bedrock.CfnGuardrail.SensitiveInformationPolicyConfigProperty:
    """Build the sensitive information policy. Every entry sets all four fields."""
    return bedrock.CfnGuardrail.SensitiveInformationPolicyConfigProperty(
        pii_entities_config=[
            bedrock.CfnGuardrail.PiiEntityConfigProperty(type=entity, **MASK)
            for entity in config.patterns.entities
        ],
        regexes_config=[
            bedrock.CfnGuardrail.RegexConfigProperty(
                name=item.name, pattern=item.pattern, description=item.description, **MASK
            )
            for item in config.patterns.regexes
        ],
    )


def policy_hash(config: AppConfig) -> str:
    """Return a short hash of the policy, so a config change publishes a new version."""
    payload = {
        "entities": config.patterns.entities,
        "regexes": [(r.name, r.pattern) for r in config.patterns.regexes],
        "messages": [BLOCKED_INPUT, BLOCKED_OUTPUT],
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:8]


class GuardrailStack(Stack):
    """Creates the guardrail with built-in entities and custom regex filters."""

    def __init__(self, scope: Construct, construct_id: str, *, config: AppConfig, **kwargs: object) -> None:
        super().__init__(scope, construct_id, **kwargs)
        removal = RemovalPolicy.RETAIN if config.retain_data else RemovalPolicy.DESTROY

        self.key = kms.Key(
            self,
            "GuardrailKey",
            description="Encrypts the indian-personal-data guardrail",
            enable_key_rotation=True,
            pending_window=Duration.days(7),
            removal_policy=removal,
        )

        # No cross_region_config (guardrail cross-Region inference stays off) and no
        # content, topic, word, or contextual grounding policies (no safeguard tier).
        self.guardrail = bedrock.CfnGuardrail(
            self,
            "Guardrail",
            name=config.guardrail_name,
            description="Masks Indian personal data with built-in entities and custom regex filters",
            blocked_input_messaging=BLOCKED_INPUT,
            blocked_outputs_messaging=BLOCKED_OUTPUT,
            kms_key_arn=self.key.key_arn,
            sensitive_information_policy_config=sensitive_information_policy(config),
        )

        self.version = bedrock.CfnGuardrailVersion(
            self,
            f"GuardrailVersion{policy_hash(config)}",
            guardrail_identifier=self.guardrail.attr_guardrail_id,
            description=f"Policy {policy_hash(config)}",
        )
        # A policy change creates a new version resource. Keep the old version until the
        # guardrail itself is deleted (which deletes every version), so AppStack still points
        # to a valid version until it deploys with the new one.
        self.version.apply_removal_policy(RemovalPolicy.RETAIN)

        self.guardrail_id = self.guardrail.attr_guardrail_id
        self.guardrail_arn = self.guardrail.attr_guardrail_arn
        self.guardrail_version = self.version.attr_version
        self.guardrail_version_arn = f"{self.guardrail_arn}:{self.guardrail_version}"

        CfnOutput(self, "GuardrailId", value=self.guardrail_id)
        CfnOutput(self, "GuardrailArn", value=self.guardrail_arn)
        CfnOutput(self, "GuardrailVersion", value=self.guardrail_version)
        CfnOutput(self, "GuardrailVersionArn", value=self.guardrail_version_arn)
        CfnOutput(self, "GuardrailKmsKeyId", value=self.key.key_id)
