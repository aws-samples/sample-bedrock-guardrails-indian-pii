# API verification

Checked 6 November 2026 against the pinned packages (`aws-cdk-lib` 2.274.0, `boto3`/`botocore` 1.43.118) and AWS documentation. These items were open in the design.

## 1. CfnGuardrail property names (aws-cdk-lib 2.274.0, Python)

Confirmed with `inspect.signature` on the installed package:

| Construct | Properties |
|---|---|
| `CfnGuardrail` | `blocked_input_messaging`, `blocked_outputs_messaging`, `name`, `automated_reasoning_policy_config`, `content_policy_config`, `contextual_grounding_policy_config`, `cross_region_config`, `description`, `kms_key_arn`, `sensitive_information_policy_config`, `tags`, `topic_policy_config`, `word_policy_config` |
| `CfnGuardrail.SensitiveInformationPolicyConfigProperty` | `pii_entities_config`, `regexes_config` |
| `CfnGuardrail.PiiEntityConfigProperty` | `action`, `type`, `input_action`, `input_enabled`, `output_action`, `output_enabled` |
| `CfnGuardrail.RegexConfigProperty` | `action`, `name`, `pattern`, `description`, `input_action`, `input_enabled`, `output_action`, `output_enabled` |
| `CfnGuardrailVersion` | `guardrail_identifier`, `description` (attribute `attr_version`) |

No naming differences from the design.

## 2. CloudWatch Logs data protection with custom identifiers

The L2 `aws_logs.DataProtectionPolicy` accepts `identifiers=[CustomDataIdentifier(name, regex)]` in 2.274.0. The synthesized policy has an Audit statement (`FindingsDestination: {}`) and a Deidentify statement (`MaskConfig: {}`), with a `Configuration.CustomDataIdentifier` block. No raw `CfnLogGroup` override is needed.

## 3. IAM resources for ApplyGuardrail and Converse

- `bedrock:ApplyGuardrail` uses the unversioned guardrail ARN, `arn:aws:bedrock:<region>:<account>:guardrail/<id>`, in every example on [Enforce the use of specific guardrails in model inference requests](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-permissions-id.html). The stack grants it on `GuardrailArn`.
- That page lists Converse among the APIs that `bedrock:InvokeModel` and the `bedrock:GuardrailIdentifier` condition key govern. Example 1 uses `StringEquals` on the versioned ARN `...:guardrail/<id>:<version>` and pairs it with an explicit Deny on `StringNotEquals`. The stack does both.
- Verified by integration test `test_iam_enforcement.py`: from the function role, Converse without `guardrailConfig`, and Converse with the DRAFT version, both return `AccessDeniedException`.
- Addition beyond Requirement 12.1: the guardrail is encrypted with a customer managed key, so callers also need `kms:Decrypt` on that key ([Create a customer managed key for your guardrail](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-permissions-kms.html)). The function role has `kms:Decrypt` on the guardrail key only.

## 4. ApplyGuardrail quotas in ap-south-1

From [Amazon Bedrock endpoints and quotas](https://docs.aws.amazon.com/general/latest/gr/bedrock.html) (default values; check your account in Service Quotas):

| Quota | ap-south-1 default |
|---|---|
| Sensitive information policy maximum input size in text units | 1,000 |
| On-demand ApplyGuardrail sensitive information filter policy text units per second | 200 |
| On-demand ApplyGuardrail requests per second | 100 |
| Regex entities in sensitive information filter | 30 (not adjustable) |
| Regex length in characters | 500 (not adjustable) |

A text unit holds up to 1,000 characters. The default `toolChunkChars` is 20,000 characters (20 text units), well under both limits.

Amazon Comprehend synchronous single-document operations accept up to 100 KB of text ([Guidelines and quotas](https://docs.aws.amazon.com/comprehend/latest/dg/guidelines-and-limits.html)). The function skips the Comprehend layer above 100,000 UTF-8 bytes and relies on the guardrail.

## 5. PutModelInvocationLoggingConfiguration fields in boto3 1.43.118

`loggingConfig` members: `cloudWatchConfig`, `s3Config`, `textDataDeliveryEnabled`, `imageDataDeliveryEnabled`, `embeddingDataDeliveryEnabled`, `videoDataDeliveryEnabled`, `audioDataDeliveryEnabled`. The provider sets text delivery on and the other four off.

## 6. Other findings for the author

- **CDK CLI version (post correction).** `aws-cdk-lib` 2.274.0 writes cloud assembly schema 55.0.0. AWS CDK CLI 2.1132.0, the version the post lists, fails with "Maximum schema version supported is 54.x.x ... You need at least CLI version 2.1148.0". The repository was synthesized and deployed with CLI 2.1148.0 (`npx aws-cdk@2.1148.0`). Update the post's prerequisites, or pin an older `aws-cdk-lib`.
- **Node.js 23.9.0.** jsii prints an end-of-life warning for Node.js 23 (supported: 22.x and 24.x). Synthesis still works. Consider listing Node.js 22 or 24 in the post.
- **cdk-nag 3.** `cdk-nag` 3.0.2 replaces `NagSuppressions` with the AWS CDK `Validations.of(...).acknowledge(...)` API, and rules with findings (IAM4, IAM5) must be acknowledged finding by finding. See `stacks/nag.py`.
- **Built-in bank account entities (C19).** The botocore 1.43.118 `GuardrailPiiEntityType` enum has 31 values. Bank-related values are `US_BANK_ACCOUNT_NUMBER`, `US_BANK_ROUTING_NUMBER`, and `INTERNATIONAL_BANK_ACCOUNT_NUMBER`. No India-specific type exists.
- **Language templates (C20).** `test-results.md` (M1) reports the results but doesn't include the template sentences or native-script names. The repository's `tests/data/language_templates.yaml` was authored for this release and reproduced 3/3 for every language. Confirm the templates or replace them with the originals.
