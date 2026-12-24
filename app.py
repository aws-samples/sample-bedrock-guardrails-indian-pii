#!/usr/bin/env python3
"""AWS CDK app entry point for the Indian personal data guardrail sample."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import aws_cdk as cdk

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from cdk_nag import AwsSolutionsChecks  # noqa: E402

from stacks.app_stack import AppStack  # noqa: E402
from stacks.config_loader import AppConfig, load_config  # noqa: E402
from stacks.guardrail_stack import GuardrailStack  # noqa: E402
from stacks.logging_stack import LoggingStack  # noqa: E402
from stacks.validators import (  # noqa: E402
    validate_cwl_identifiers,
    validate_guardrail_regexes,
    validate_model_id,
    validate_region,
)


def validate(config: AppConfig) -> None:
    """Run every synth-time validator before any stack is created."""
    validate_region(config.region)
    validate_model_id(config.model_id)
    validate_guardrail_regexes(config.patterns.regexes)
    validate_cwl_identifiers(config.patterns.cwl_identifiers)


def build_app(app: cdk.App) -> tuple[GuardrailStack, LoggingStack, AppStack]:
    """Create the three stacks in order: GuardrailStack, LoggingStack, AppStack."""
    config = load_config(app.node.try_get_context)
    validate(config)
    env = cdk.Environment(account=os.environ.get("CDK_DEFAULT_ACCOUNT"), region=config.region)

    guardrail = GuardrailStack(app, "GuardrailStack", config=config, env=env,
                               description="Amazon Bedrock guardrail for Indian personal data")
    logging_stack = LoggingStack(app, "LoggingStack", config=config, env=env,
                                 description="Protected Amazon Bedrock model invocation logging")
    app_stack = AppStack(app, "AppStack", config=config, guardrail=guardrail, env=env,
                         description="Request flow function and IAM-authorized API")
    logging_stack.add_stack_dependency(guardrail)
    app_stack.add_stack_dependency(logging_stack)

    cdk.Validations.of(app).add_plugins(AwsSolutionsChecks(app))
    return guardrail, logging_stack, app_stack


if __name__ == "__main__":
    cdk_app = cdk.App()
    build_app(cdk_app)
    cdk_app.synth()
