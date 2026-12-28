"""Build the CDK app for assertion tests without bundling or AWS access."""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Any

import aws_cdk as cdk
from aws_cdk.assertions import Template

TEST_ACCOUNT = "123456789012"


def synth(context: tuple[tuple[str, Any], ...] = ()) -> dict[str, Template]:
    """Synthesize the three stacks with extra ``context`` and return their templates."""
    return _synth(context)


@lru_cache(maxsize=None)
def _synth(context: tuple[tuple[str, Any], ...]) -> dict[str, Template]:
    os.environ["CDK_DEFAULT_ACCOUNT"] = TEST_ACCOUNT
    from app import build_app

    ctx: dict[str, Any] = {"aws:cdk:bundling-stacks": [], "@aws-cdk/core:defaultCrossStackReferences": "weak"}
    ctx.update(dict(context))
    app = cdk.App(context=ctx)
    stacks = build_app(app)
    return {stack.stack_name: Template.from_stack(stack) for stack in stacks}


def resources(template: Template, resource_type: str) -> dict[str, Any]:
    """Return resources of ``resource_type`` from ``template``."""
    return template.find_resources(resource_type)


def only(template: Template, resource_type: str) -> dict[str, Any]:
    """Return the single resource of ``resource_type``."""
    found = resources(template, resource_type)
    assert len(found) == 1, f"expected one {resource_type}, found {len(found)}"
    return next(iter(found.values()))
