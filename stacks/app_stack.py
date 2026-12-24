"""AppStack: the AWS Lambda function and the IAM-authorized Amazon API Gateway API."""

from __future__ import annotations

import json

from aws_cdk import CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_apigateway as apigw
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from constructs import Construct

from stacks.bundling import lambda_code
from stacks.config_loader import AppConfig
from stacks.nag import acknowledge, acknowledge_findings
from stacks.guardrail_stack import GuardrailStack

FUNCTION_NAME = "indian-pii-filter"
FUNCTION_LOG_GROUP = f"/aws/lambda/{FUNCTION_NAME}"
API_LOG_GROUP = "/aws/apigateway/indian-pii-filter-access"

# Access log fields: no request or response bodies.
ACCESS_LOG_FORMAT = {
    "requestId": "$context.requestId",
    "requestTime": "$context.requestTime",
    "httpMethod": "$context.httpMethod",
    "resourcePath": "$context.resourcePath",
    "status": "$context.status",
    "latency": "$context.responseLatency",
    "caller": "$context.identity.caller",
    "userArn": "$context.identity.userArn",
    "sourceIp": "$context.identity.sourceIp",
    "protocol": "$context.protocol",
    "responseLength": "$context.responseLength",
}


class AppStack(Stack):
    """Creates the request flow function and its IAM-authorized API."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        config: AppConfig,
        guardrail: GuardrailStack,
        **kwargs: object,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        removal = RemovalPolicy.RETAIN if config.retain_data else RemovalPolicy.DESTROY
        region, account = self.region, self.account

        key = kms.Key(
            self,
            "FunctionLogsKey",
            description="Encrypts the function and API access log groups",
            enable_key_rotation=True,
            pending_window=Duration.days(7),
            removal_policy=removal,
        )
        key.add_to_resource_policy(
            iam.PolicyStatement(
                sid="AllowCloudWatchLogs",
                principals=[iam.ServicePrincipal(f"logs.{region}.amazonaws.com")],
                actions=["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"],
                resources=["*"],
                conditions={
                    "ArnLike": {
                        "kms:EncryptionContext:aws:logs:arn": [
                            f"arn:aws:logs:{region}:{account}:log-group:{FUNCTION_LOG_GROUP}",
                            f"arn:aws:logs:{region}:{account}:log-group:{API_LOG_GROUP}",
                        ]
                    }
                },
            )
        )
        function_logs = logs.LogGroup(
            self,
            "FunctionLogGroup",
            log_group_name=FUNCTION_LOG_GROUP,
            retention=logs.RetentionDays.ONE_MONTH,
            encryption_key=key,
            removal_policy=removal,
        )

        role = iam.Role(
            self,
            "FunctionRole",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            description="Least-privilege role for the Indian personal data filter function",
        )
        profile_arn = f"arn:aws:bedrock:{region}:{account}:inference-profile/{config.model_id}"
        model_arns = [
            f"arn:aws:bedrock:{r}::foundation-model/{config.foundation_model_id}" for r in config.inference_regions
        ]
        guardrail_version_arn = guardrail.guardrail_version_arn
        role.add_to_policy(
            iam.PolicyStatement(
                sid="InvokeModelWithRequiredGuardrail",
                actions=["bedrock:InvokeModel"],
                resources=[profile_arn, *model_arns],
                conditions={"StringEquals": {"bedrock:GuardrailIdentifier": guardrail_version_arn}},
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(
                sid="DenyInvokeModelWithoutRequiredGuardrail",
                effect=iam.Effect.DENY,
                actions=["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
                resources=[profile_arn, *model_arns],
                conditions={"StringNotEquals": {"bedrock:GuardrailIdentifier": guardrail_version_arn}},
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(
                sid="ApplyGuardrail",
                actions=["bedrock:ApplyGuardrail"],
                resources=[guardrail.guardrail_arn],
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(
                sid="DecryptGuardrail",
                actions=["kms:Decrypt"],
                resources=[guardrail.key.key_arn],
            )
        )
        # Amazon Comprehend PII actions don't support resource-level permissions.
        role.add_to_policy(
            iam.PolicyStatement(
                sid="ComprehendPii",
                actions=["comprehend:ContainsPiiEntities", "comprehend:DetectPiiEntities"],
                resources=["*"],
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(
                sid="OwnLogGroup",
                actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                resources=[function_logs.log_group_arn],
            )
        )
        acknowledge_findings(
            role,
            "AwsSolutions-IAM5",
            ["Resource::*"],
            "Amazon Comprehend ContainsPiiEntities and DetectPiiEntities don't support resource-level permissions.",
        )

        environment = {
            "MODEL_ID": config.model_id,
            "GUARDRAIL_ID": guardrail.guardrail_id,
            "GUARDRAIL_VERSION": guardrail.guardrail_version,
            "ENABLE_COMPREHEND": str(config.enable_comprehend).lower(),
            "COMPREHEND_MIN_SCORE": str(config.comprehend_min_score),
            "LATIN_SCRIPT_THRESHOLD": str(config.latin_script_threshold),
            "CHECK_DIGIT_VALIDATOR": "on" if config.enable_check_digit_validator else "off",
            "AADHAAR_CHECKSUM": config.aadhaar_checksum,
            "TOOL_CHUNK_CHARS": str(config.tool_chunk_chars),
            "TRACE": "disabled",
            "ALLOW_DEBUG_TRACE": str(config.allow_debug_trace).lower(),
            "ENABLE_IAM_TEST_HOOK": str(config.enable_iam_test_hook).lower(),
        }
        self.function = lambda_.Function(
            self,
            "PiiFilterFunction",
            function_name=FUNCTION_NAME,
            runtime=lambda_.Runtime.PYTHON_3_13,
            architecture=lambda_.Architecture.ARM_64,
            handler="pii_filter.handler.handler",
            code=lambda_code(),
            timeout=Duration.seconds(60),
            memory_size=512,
            role=role,
            log_group=function_logs,
            environment=environment,
            description="Normalizes digits, applies Amazon Comprehend and the guardrail, and masks tool results",
        )
        self.function.node.add_dependency(role)
        acknowledge(self.function, "AwsSolutions-L1", "Python 3.13 is the runtime the blog post tests and pins.")

        api_logs = logs.LogGroup(
            self,
            "ApiAccessLogGroup",
            log_group_name=API_LOG_GROUP,
            retention=logs.RetentionDays.ONE_MONTH,
            encryption_key=key,
            removal_policy=removal,
        )
        self.api = apigw.RestApi(
            self,
            "PiiFilterApi",
            rest_api_name="indian-pii-filter",
            description="IAM-authorized API for the Indian personal data filter",
            endpoint_types=[apigw.EndpointType.REGIONAL],
            cloud_watch_role=True,
            deploy_options=apigw.StageOptions(
                stage_name="v1",
                throttling_rate_limit=config.api_rate_limit,
                throttling_burst_limit=config.api_burst_limit,
                access_log_destination=apigw.LogGroupLogDestination(api_logs),
                access_log_format=apigw.AccessLogFormat.custom(json.dumps(ACCESS_LOG_FORMAT)),
                logging_level=apigw.MethodLoggingLevel.ERROR,
                data_trace_enabled=False,
                metrics_enabled=True,
            ),
            default_method_options=apigw.MethodOptions(authorization_type=apigw.AuthorizationType.IAM),
        )
        request_properties = {
            "message": apigw.JsonSchema(type=apigw.JsonSchemaType.STRING, min_length=1, max_length=8000),
            "system": apigw.JsonSchema(type=[apigw.JsonSchemaType.STRING, apigw.JsonSchemaType.NULL]),
            "debugTrace": apigw.JsonSchema(type=apigw.JsonSchemaType.BOOLEAN),
        }
        if config.enable_iam_test_hook:
            # Test-only field; the schema accepts it only in test deployments.
            request_properties["iamTestHook"] = apigw.JsonSchema(
                type=apigw.JsonSchemaType.STRING, enum=["no-guardrail", "draft-version", "other-guardrail"]
            )
        model = self.api.add_model(
            "ChatRequest",
            content_type="application/json",
            model_name="ChatRequest",
            schema=apigw.JsonSchema(
                schema=apigw.JsonSchemaVersion.DRAFT4,
                type=apigw.JsonSchemaType.OBJECT,
                required=["message"],
                properties=request_properties,
                # Reject unknown fields, so iamTestHook fails validation unless the hook is deployed.
                additional_properties=False,
            ),
        )
        validator = self.api.add_request_validator(
            "RequestValidator", validate_request_body=True, validate_request_parameters=True
        )
        chat = self.api.root.add_resource("chat")
        chat.add_method(
            "POST",
            apigw.LambdaIntegration(self.function, proxy=True),
            authorization_type=apigw.AuthorizationType.IAM,
            request_validator=validator,
            request_models={"application/json": model},
        )

        acknowledge(
            self.api,
            "AwsSolutions-APIG3",
            "The reference implementation uses IAM authorization and stage throttling; add AWS WAF for production.",
        )
        acknowledge(
            self.api,
            "AwsSolutions-COG4",
            "The API uses AWS_IAM authorization (SigV4) instead of an Amazon Cognito user pool.",
        )
        acknowledge_findings(
            self.api,
            "AwsSolutions-IAM4",
            ["Policy::arn:<AWS::Partition>:iam::aws:policy/service-role/AmazonAPIGatewayPushToCloudWatchLogs"],
            "API Gateway's account-level CloudWatch role uses the AWS managed AmazonAPIGatewayPushToCloudWatchLogs "
            "policy.",
        )

        CfnOutput(self, "ApiUrl", value=f"{self.api.url}chat")
        CfnOutput(self, "FunctionName", value=self.function.function_name)
        CfnOutput(self, "FunctionRoleArn", value=role.role_arn)
