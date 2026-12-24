"""AWS Lambda asset bundling with pinned dependencies.

The asset contains ``src/pii_filter``, ``src/logging_config_provider``, a copy of
``config/*.yaml``, and the packages in ``requirements-lambda.txt`` (boto3 1.43.118),
so the function doesn't rely on the SDK built into the runtime.

Bundling runs locally with ``pip --platform`` for ARM64 Linux wheels. If that fails,
CDK falls back to the AWS SAM build image for Python 3.13 through Docker or Finch.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import jsii
from aws_cdk import BundlingOptions, ILocalBundling
from aws_cdk import aws_lambda as lambda_

REPO_ROOT = Path(__file__).resolve().parents[1]
ASSET_EXCLUDES = [
    ".venv", ".git", "cdk.out", "tests", "reports", "docs", "examples", "experiments",
    "scripts", "**/__pycache__", ".pytest_cache", ".hypothesis", "*.md", ".DS_Store",
]
PACKAGES = ("pii_filter", "logging_config_provider")


def _copy_sources(output_dir: Path) -> None:
    for package in PACKAGES:
        shutil.copytree(
            REPO_ROOT / "src" / package,
            output_dir / package,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("__pycache__"),
        )
    config_out = output_dir / "pii_filter" / "config"
    config_out.mkdir(parents=True, exist_ok=True)
    for yaml_file in (REPO_ROOT / "config").glob("*.yaml"):
        shutil.copy2(yaml_file, config_out / yaml_file.name)


@jsii.implements(ILocalBundling)
class LocalPipBundling:
    """Bundle with the local pip, targeting manylinux ARM64 wheels for Python 3.13."""

    def try_bundle(self, output_dir: str, *_args: Any, **_options: Any) -> bool:
        """Install pinned dependencies and copy sources into ``output_dir``."""
        out = Path(output_dir)
        # The command is a fixed argument list (no shell): python3, which is also what cdk.json
        # uses to run this app, pinned pip flags, and the repository's own requirements-lambda.txt.
        # No user or network input reaches it.
        try:
            subprocess.run(  # nosec B603
                [
                    "python3", "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
                    "--no-compile", "--platform", "manylinux2014_aarch64", "--implementation", "cp",
                    "--python-version", "3.13", "--only-binary=:all:", "--target", str(out),
                    "-r", str(REPO_ROOT / "requirements-lambda.txt"),
                ],
                shell=False, check=True, capture_output=True, timeout=600,
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            return False
        _copy_sources(out)
        return True


def lambda_code() -> lambda_.Code:
    """Return the shared AWS Lambda asset."""
    docker_command = (
        "pip install --no-compile -r requirements-lambda.txt -t /asset-output"
        " && cp -r src/pii_filter src/logging_config_provider /asset-output/"
        " && mkdir -p /asset-output/pii_filter/config"
        " && cp config/*.yaml /asset-output/pii_filter/config/"
    )
    return lambda_.Code.from_asset(
        str(REPO_ROOT),
        exclude=ASSET_EXCLUDES,
        bundling=BundlingOptions(
            image=lambda_.Runtime.PYTHON_3_13.bundling_image,
            command=["bash", "-c", docker_command],
            local=LocalPipBundling(),
            platform="linux/arm64",
        ),
    )
