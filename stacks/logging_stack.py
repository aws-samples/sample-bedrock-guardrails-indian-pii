"""LoggingStack: protected log group and Amazon Bedrock model invocation logging.

Model invocation logging records the original request in the ``input`` field
regardless of guardrail intervention, so the log group is encrypted with a customer
managed AWS KMS key, keeps logs for a deliberate retention period, masks Aadhaar, VID,
and PAN values at ingestion with a data protection policy, and comes with a reader
policy that denies ``logs:Unmask``.
"""

from __future__ import annotations

from aws_cdk import CfnOutput, CustomResource, Duration, RemovalPolicy, Stack
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import custom_resources as cr
from constructs import Construct

from stacks.bundling import lambda_code
from stacks.config_loader import AppConfig
from stacks.nag import acknowledge, acknowledge_findings, nag_account, nag_region

LOG_GROUP_NAME = "/bedrock/invocation-logs/indian-pii"
PROVIDER_LOG_GROUP_NAME = "/aws/lambda/indian-pii-invocation-logging-provider"
FRAMEWORK_LOG_GROUP_NAME = "/aws/lambda/indian-pii-invocation-logging-framework"
PREVIOUS_CONFIG_PARAMETER = "/indian-pii/previous-invocation-logging-config"

RETENTION = {
    1: logs.RetentionDays.ONE_DAY, 3: logs.RetentionDays.THREE_DAYS, 5: logs.RetentionDays.FIVE_DAYS,
    7: logs.RetentionDays.ONE_WEEK, 14: logs.RetentionDays.TWO_WEEKS, 30: logs.RetentionDays.ONE_MONTH,
    60: logs.RetentionDays.TWO_MONTHS, 90: logs.RetentionDays.THREE_MONTHS,
    120: logs.RetentionDays.FOUR_MONTHS, 150: logs.RetentionDays.FIVE_MONTHS,
    180: logs.RetentionDays.SIX_MONTHS, 365: logs.RetentionDays.ONE_YEAR,
    400: logs.RetentionDays.THIRTEEN_MONTHS, 545: logs.RetentionDays.EIGHTEEN_MONTHS,
    731: logs.RetentionDays.TWO_YEARS, 1096: logs.RetentionDays.THREE_YEARS,
    1827: logs.RetentionDays.FIVE_YEARS, 2192: logs.RetentionDays.SIX_YEARS,
    2557: logs.RetentionDays.SEVEN_YEARS, 2922: logs.RetentionDays.EIGHT_YEARS,
    3288: logs.RetentionDays.NINE_YEARS, 3653: logs.RetentionDays.TEN_YEARS,
}


def retention_days(days: int) -> logs.RetentionDays:
    """Map ``logRetentionDays`` to a CloudWatch Logs retention value."""
    try:
        return RETENTION[days]
    except KeyError as exc:
        raise ValueError(f"logRetentionDays must be one of {sorted(RETENTION)}, got {days}") from exc


class LoggingStack(Stack):
    """Creates the invocation log group, its protections, and the logging configuration."""

    def __init__(self, scope: Construct, construct_id: str, *, config: AppConfig, **kwargs: object) -> None:
        super().__init__(scope, construct_id, **kwargs)
        removal = RemovalPolicy.RETAIN if config.retain_data else RemovalPolicy.DESTROY
        region, account = self.region, self.account
        log_group_arn = f"arn:aws:logs:{region}:{account}:log-group:{LOG_GROUP_NAME}"
        provider_log_group_arn = f"arn:aws:logs:{region}:{account}:log-group:{PROVIDER_LOG_GROUP_NAME}"
        framework_log_group_arn = f"arn:aws:logs:{region}:{account}:log-group:{FRAMEWORK_LOG_GROUP_NAME}"

        self.key = kms.Key(
            self,
            "LogsKey",
            description="Encrypts the Amazon Bedrock invocation log group",
            enable_key_rotation=True,
            pending_window=Duration.days(7),
            removal_policy=removal,
        )
        self.key.add_to_resource_policy(
            iam.PolicyStatement(
                sid="AllowCloudWatchLogs",
                principals=[iam.ServicePrincipal(f"logs.{region}.amazonaws.com")],
                actions=["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"],
                resources=["*"],
                conditions={
                    "ArnLike": {
                        "kms:EncryptionContext:aws:logs:arn": [
                            log_group_arn, provider_log_group_arn, framework_log_group_arn,
                        ]
                    }
                },
            )
        )

        data_protection = logs.DataProtectionPolicy(
            name="indian-pii-data-protection",
            description="Masks Aadhaar, VID, and PAN values in invocation logs",
            identifiers=[logs.CustomDataIdentifier(i.name, i.regex) for i in config.patterns.cwl_identifiers],
        )
        self.log_group = logs.LogGroup(
            self,
            "InvocationLogGroup",
            log_group_name=LOG_GROUP_NAME,
            encryption_key=self.key,
            retention=retention_days(config.log_retention_days),
            data_protection_policy=data_protection,
            removal_policy=removal,
        )

        self.logging_role = iam.Role(
            self,
            "BedrockInvocationLoggingRole",
            description="Lets Amazon Bedrock write model invocation logs",
            assumed_by=iam.ServicePrincipal(
                "bedrock.amazonaws.com",
                conditions={
                    "StringEquals": {"aws:SourceAccount": account},
                    "ArnLike": {"aws:SourceArn": f"arn:aws:bedrock:{region}:{account}:*"},
                },
            ),
        )
        self.logging_role.add_to_policy(
            iam.PolicyStatement(
                actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                resources=[f"{log_group_arn}:*"],
            )
        )

        nag_log_streams = (
            f"Resource::arn:aws:logs:{nag_region(self)}:{nag_account(self)}:log-group:{LOG_GROUP_NAME}:*"
        )
        acknowledge_findings(
            self.logging_role,
            "AwsSolutions-IAM5",
            [nag_log_streams],
            "Log stream ARNs need the :* suffix; the resource is scoped to the invocation log group.",
        )

        self.reader_policy = iam.ManagedPolicy(
            self,
            "LogReaderNoUnmask",
            managed_policy_name=f"LogReaderNoUnmask-{region}",
            description="Read the invocation log group in the masked view only",
            statements=[
                iam.PolicyStatement(
                    sid="ReadInvocationLogs",
                    actions=["logs:GetLogEvents", "logs:FilterLogEvents", "logs:StartQuery", "logs:DescribeLogStreams"],
                    resources=[log_group_arn, f"{log_group_arn}:*"],
                ),
                iam.PolicyStatement(
                    sid="ReadQueryResults",
                    actions=["logs:GetQueryResults"],
                    resources=["*"],
                ),
                iam.PolicyStatement(
                    sid="DenyUnmask",
                    effect=iam.Effect.DENY,
                    actions=["logs:Unmask"],
                    resources=["*"],
                ),
            ],
        )
        acknowledge_findings(
            self.reader_policy,
            "AwsSolutions-IAM5",
            [nag_log_streams, "Resource::*"],
            "logs:GetQueryResults doesn't support resource-level permissions, the Deny on logs:Unmask uses * on "
            "purpose, and :* covers only the log streams in the invocation log group.",
        )

        if config.enable_invocation_logging:
            self._invocation_logging(config, removal)

        CfnOutput(self, "LogGroupName", value=self.log_group.log_group_name)
        CfnOutput(self, "LogGroupArn", value=self.log_group.log_group_arn)
        CfnOutput(self, "LogsKmsKeyId", value=self.key.key_id)
        CfnOutput(self, "LogReaderPolicyArn", value=self.reader_policy.managed_policy_arn)

    def _invocation_logging(self, config: AppConfig, removal: RemovalPolicy) -> None:
        provider_log_group = logs.LogGroup(
            self,
            "ProviderLogGroup",
            log_group_name=PROVIDER_LOG_GROUP_NAME,
            encryption_key=self.key,
            retention=logs.RetentionDays.ONE_MONTH,
            removal_policy=RemovalPolicy.DESTROY,
        )
        provider_role = iam.Role(
            self,
            "ProviderRole",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            description="Configures Amazon Bedrock model invocation logging",
        )
        provider_role.add_to_policy(
            iam.PolicyStatement(
                actions=[
                    "bedrock:GetModelInvocationLoggingConfiguration",
                    "bedrock:PutModelInvocationLoggingConfiguration",
                    "bedrock:DeleteModelInvocationLoggingConfiguration",
                ],
                resources=["*"],
            )
        )
        provider_role.add_to_policy(
            iam.PolicyStatement(actions=["iam:PassRole"], resources=[self.logging_role.role_arn])
        )
        provider_role.add_to_policy(
            iam.PolicyStatement(
                actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                resources=[f"{provider_log_group.log_group_arn}"],
            )
        )
        # The configuration replaced under overwriteInvocationLogging=true is saved here and
        # restored on delete.
        previous_config_arn = (
            f"arn:aws:ssm:{self.region}:{self.account}:parameter{PREVIOUS_CONFIG_PARAMETER}"
        )
        provider_role.add_to_policy(
            iam.PolicyStatement(
                actions=["ssm:GetParameter", "ssm:PutParameter", "ssm:DeleteParameter"],
                resources=[previous_config_arn],
            )
        )
        if config.overwrite_invocation_logging:
            # Restoring the replaced configuration passes its role, which this stack doesn't know.
            provider_role.add_to_policy(
                iam.PolicyStatement(
                    actions=["iam:PassRole"],
                    resources=["*"],
                    conditions={"StringEquals": {"iam:PassedToService": "bedrock.amazonaws.com"}},
                )
            )
        framework_log_group = logs.LogGroup(
            self,
            "ProviderFrameworkLogGroup",
            log_group_name=FRAMEWORK_LOG_GROUP_NAME,
            encryption_key=self.key,
            retention=logs.RetentionDays.ONE_MONTH,
            removal_policy=RemovalPolicy.DESTROY,
        )
        on_event = lambda_.Function(
            self,
            "InvocationLoggingHandler",
            runtime=lambda_.Runtime.PYTHON_3_13,
            architecture=lambda_.Architecture.ARM_64,
            handler="logging_config_provider.index.on_event",
            code=lambda_code(),
            timeout=Duration.minutes(3),
            memory_size=256,
            role=provider_role,
            log_group=provider_log_group,
            description="Checks, writes, and deletes the Amazon Bedrock invocation logging configuration",
        )
        provider = cr.Provider(
            self, "InvocationLoggingProvider", on_event_handler=on_event, log_group=framework_log_group
        )
        resource = CustomResource(
            self,
            "InvocationLoggingConfig",
            service_token=provider.service_token,
            resource_type="Custom::BedrockInvocationLogging",
            properties={
                "LogGroupName": self.log_group.log_group_name,
                "RoleArn": self.logging_role.role_arn,
                "Overwrite": "true" if config.overwrite_invocation_logging else "false",
                "PreviousConfigParameter": PREVIOUS_CONFIG_PARAMETER,
            },
        )
        # The data protection policy is part of the log group, so it exists before logging starts.
        resource.node.add_dependency(self.log_group)
        resource.node.add_dependency(self.logging_role)

        acknowledge_findings(
            provider_role,
            "AwsSolutions-IAM5",
            ["Resource::*"],
            "Bedrock Get/Put/DeleteModelInvocationLoggingConfiguration don't support resource-level permissions. "
            "With overwriteInvocationLogging=true, iam:PassRole on * (limited to iam:PassedToService "
            "bedrock.amazonaws.com) lets the handler restore the replaced configuration, whose role isn't known "
            "at synth time.",
        )
        handler_logical_id = self.get_logical_id(on_event.node.default_child)
        acknowledge_findings(
            provider,
            "AwsSolutions-IAM5",
            [f"Resource::<{handler_logical_id}.Arn>:*"],
            "The AWS CDK provider framework invokes any version of the handler function it manages.",
        )
        acknowledge_findings(
            provider,
            "AwsSolutions-IAM4",
            ["Policy::arn:<AWS::Partition>:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"],
            "The AWS CDK provider framework uses AWSLambdaBasicExecutionRole for its own function.",
        )
        acknowledge(provider, "AwsSolutions-L1", "The AWS CDK provider framework chooses its own Node.js runtime.")
        acknowledge(on_event, "AwsSolutions-L1", "Python 3.13 is the runtime the blog post tests and pins.")
