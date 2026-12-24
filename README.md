# Filter Indian personal data in prompts with Amazon Bedrock Guardrails

This repository is the companion to the AWS Security Blog post [Filter Indian personal data in prompts with Amazon Bedrock Guardrails](https://aws.amazon.com/blogs/security/). It deploys an [Amazon Bedrock Guardrails](https://aws.amazon.com/bedrock/guardrails/) configuration that masks Aadhaar numbers, Aadhaar Virtual IDs (VIDs), Permanent Account Numbers (PANs), Indian Financial System Codes (IFSCs), Unified Payments Interface (UPI) IDs, names, addresses, ages, phone numbers, and email addresses. It also includes the tests that reproduce every behavior the post reports.

This is a reference implementation, not a production-ready solution. Add your own hardening, testing, and compliance review before you use it with real data.

Rule 6(1)(a) of India's Digital Personal Data Protection (DPDP) Rules, 2025 lists masking as an example data security measure. This sample helps you address that safeguard. It doesn't by itself make a workload compliant, and this repository isn't legal advice.

## Architecture

![Architecture for filtering Indian personal data in a generative AI application on Amazon Bedrock in India](docs/architecture.jpg)

*Figure 1: Filtering Indian personal data in a generative AI application on Amazon Bedrock in India*

Requests flow left to right through the following steps:

1. A user message reaches an [AWS Lambda](https://aws.amazon.com/lambda/) function through an [Amazon API Gateway](https://aws.amazon.com/api-gateway/) REST API that uses AWS Identity and Access Management (IAM) authorization.
2. The function converts Indian-script digits to ASCII. For Latin-script text (English and Hinglish), it also redacts what [Amazon Comprehend](https://aws.amazon.com/comprehend/) finds.
3. The function calls the Converse API on `bedrock-runtime` in ap-south-1 with the guardrail's numbered version, which masks the input.
4. Amazon Bedrock routes the masked prompt through the India inference profile (`in.`) to ap-south-1 or ap-south-2.
5. The guardrail masks personal data in the model response. If the response contains Indian-script digits, the function converts them to ASCII and checks the response again with the ApplyGuardrail API (`source="OUTPUT"`), so the regex filters can match.
6. The function masks tool results with the ApplyGuardrail API (`source="OUTPUT"`) before it returns them to the model.
7. The function returns the response. Trace is off by default. When you turn it on for diagnostics, the function removes the trace before it returns the response.
8. Model invocation logging writes to an AWS Key Management Service (AWS KMS) encrypted log group with an Amazon CloudWatch Logs data protection policy.

The repository deploys three AWS Cloud Development Kit (AWS CDK) stacks in this order:

| Stack | Resources |
|---|---|
| `GuardrailStack` | Guardrail, numbered guardrail version, customer managed KMS key |
| `LoggingStack` | Invocation log group with data protection policy, KMS key, Amazon Bedrock logging role, invocation logging configuration (custom resource), `LogReaderNoUnmask` managed policy |
| `AppStack` | Request flow function, IAM-authorized API, function and API log groups, KMS key |

The pattern list lives in one file, `config/patterns.yaml`. The AWS CDK stacks, the function, the boto3 example, and the tests all read it.

## Prerequisites

You need the following:

- An AWS account with permissions to create guardrails, IAM roles, Lambda functions, KMS keys, log groups, and API Gateway APIs.
- Asia Pacific (Mumbai) `ap-south-1` as your source Region. Service control policies (SCPs), if you use them, must allow both `ap-south-1` and `ap-south-2`, because the India inference profile routes between them.
- Model access to Anthropic Claude Haiku 4.5 through `in.anthropic.claude-haiku-4-5-20251001-v1:0`.
- Python 3.10 or later (3.13 recommended).
- AWS Command Line Interface (AWS CLI) v2, Node.js, and the AWS CDK CLI.

The blog post lists AWS CLI 2.27.10, Node.js 23.9.0, and AWS CDK CLI 2.1132.0. The pinned `aws-cdk-lib` 2.274.0 needs AWS CDK CLI 2.1148.0 or later; CLI 2.1132.0 stops with a cloud assembly schema error. This repository was deployed with AWS CLI 2.27.10, Node.js 23.9.0, and AWS CDK CLI 2.1148.0. Node.js 23 works but prints an end-of-life warning, so we recommend Node.js 22 or 24.

`requirements.txt` pins `aws-cdk-lib==2.274.0`, `constructs==10.8.1`, `boto3==1.43.118`, and `botocore==1.43.118`. The Lambda function bundles boto3 1.43.118 instead of using the SDK built into the runtime.

## Deploy

Clone the repository, install the dependencies, bootstrap the account, and deploy the stacks:

```bash
git clone https://github.com/aws-samples/sample-bedrock-guardrails-indian-pii.git
cd sample-bedrock-guardrails-indian-pii
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# Replace ACCOUNT_ID with your 12-digit AWS account ID
cdk bootstrap aws://ACCOUNT_ID/ap-south-1
cdk deploy --all
```

If your installed CDK CLI is older than 2.1148.0, run the same commands with `npx aws-cdk@2.1148.0` in place of `cdk`.

The Lambda asset is bundled locally with `pip install --platform manylinux2014_aarch64`. If that fails, the AWS CDK falls back to a container build with Docker or Finch.

Model invocation logging is an account-wide and Region-wide setting. If your account already has a configuration in ap-south-1, the deployment stops with a message instead of replacing it. To replace it, deploy with `-c overwriteInvocationLogging=true`. The replaced configuration is saved to the SSM parameter `/indian-pii/previous-invocation-logging-config` and restored when you destroy the stacks. If the restore fails (for example, because its role no longer exists), the configuration is deleted instead. To skip invocation logging, deploy with `-c enableInvocationLogging=false`.

If another configuration replaces this stack's configuration later, a stack update leaves it in place and logs a warning instead of failing, so a rollback can't get stuck.

The API stage turns on CloudWatch logging, which sets the account-level API Gateway CloudWatch role in ap-south-1.

### Try it

Verify the guardrail with the ApplyGuardrail API:

```bash
bash examples/apply_guardrail.sh
# Fake Aadhaar {IN_AADHAAR}, fake PAN {IN_PAN}
```

Call the API with a SigV4-signed request. The caller needs `execute-api:Invoke` on the API:

```bash
python examples/invoke_api.py "Look up customer C-1001 and repeat their PAN and Aadhaar number."
```

An unsigned request returns `403` with `MissingAuthenticationTokenException`.

To create the guardrail with boto3 instead of the AWS CDK, run `python examples/create_guardrail.py --publish-version`. Its request matches the post's excerpt, and a unit test keeps it in sync with the AWS CDK stack.

## Context values

Pass context values with `-c key=value`. The defaults live in `cdk.json`.

| Key | Default | Purpose |
|---|---|---|
| `region` | `ap-south-1` | Source Region |
| `guardrailName` | `indian-personal-data` | Guardrail name |
| `aadhaarFirstDigit` | `strict` | `strict` gives `[2-9]`; `relaxed` gives `[0-9]`. The `[2-9]` start is a heuristic. |
| `useRestrictedUpi` | `false` | Match UPI IDs only for the handles in `config/upi_handles.yaml` |
| `modelId` | `in.anthropic.claude-haiku-4-5-20251001-v1:0` | Synthesis fails for a `global.` profile |
| `foundationModelId` | `anthropic.claude-haiku-4-5-20251001-v1:0` | Foundation model in the IAM policy |
| `inferenceRegions` | `["ap-south-1","ap-south-2"]` | Regions for the foundation model ARNs |
| `enableComprehend` | `true` | Amazon Comprehend layer for Latin-script text |
| `comprehendMinScore` | `0.8` | Minimum Comprehend score to redact |
| `latinScriptThreshold` | `0.8` | Share of letters that must be ASCII for the Comprehend layer to run |
| `enableCheckDigitValidator` | `false` | Optional relabeling of numeric placeholders |
| `aadhaarChecksum` | `verhoeff` | Checksum the validator uses (`verhoeff` or `luhn`) |
| `enableInvocationLogging` | `true` | Configure model invocation logging |
| `overwriteInvocationLogging` | `false` | Replace an existing account and Region configuration |
| `logRetentionDays` | `365` | Invocation log retention |
| `retainData` | `false` | `true` keeps the KMS keys and log groups after `cdk destroy` |
| `toolChunkChars` | `20000` | Chunk size for ApplyGuardrail on long tool results. The default is 20 text units, under the ap-south-1 defaults for sensitive information policy input size (1,000 text units) and throughput (200 text units per second). See [Amazon Bedrock endpoints and quotas](https://docs.aws.amazon.com/general/latest/gr/bedrock.html) and check your account's values. |
| `apiRateLimit`, `apiBurstLimit` | `10`, `20` | API stage throttling |
| `allowDebugTrace` | `false` | Honor a request's `debugTrace` flag. Traces hold original values. |
| `enableIamTestHook` | `false` | Test-only path for the IAM enforcement test. Don't turn it on outside test accounts. |

## Run the tests

Install the development dependencies:

```bash
pip install -r requirements-dev.txt
```

Unit tests run offline in a few seconds:

```bash
python -m pytest tests/unit -v
```

Integration tests call AWS in ap-south-1 with synthetic data. They need the deployed stacks and skip if the stacks or credentials are missing. Tests marked `observational` assert behavior the post reports from testing, which AWS might change. Tests marked `slow` poll AWS CloudTrail for up to 15 minutes.

```bash
RUN_INTEGRATION=1 python -m pytest tests/integration -v -m "not slow"
RUN_INTEGRATION=1 python -m pytest tests/integration -v -m observational
RUN_INTEGRATION=1 python -m pytest tests/integration -v -m slow
```

The two IAM tests need different deployments. On the default deployment, `test_default_deployment_rejects_iam_test_hook` runs and the enforcement tests skip. To run the enforcement tests (no guardrail, the DRAFT version, and a different guardrail must all be denied), redeploy with the test-only hook, run them, then redeploy without it:

```bash
cdk deploy --all -c enableIamTestHook=true
RUN_INTEGRATION=1 python -m pytest tests/integration/test_iam_enforcement.py -v
cdk deploy --all
```

To rebuild the claim report:

```bash
RUN_INTEGRATION=1 python -m pytest tests --json-report --json-report-file=reports/pytest.json
python experiments/devanagari_regex.py
python scripts/build_claim_report.py reports/pytest.json
```

The report goes to `docs/claim-verification.md`. Test reports under `reports/` hold counts and placeholder strings only and are gitignored.

### Add a language

Add a block to `tests/data/language_templates.yaml` with a template that uses `{name}`, `{phone}`, and `{address}`, a value for each person, and a `documentation` label. The language test picks it up with no code changes and writes per-language counts to `reports/language-coverage.md`.

## Language support

Documented support for detecting personal data differs by service:

| Capability | Documented languages |
|---|---|
| Guardrails sensitive information filters | 17 languages; Hindi is the only Indian language listed. See [Languages supported by Amazon Bedrock Guardrails](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-supported-languages.html). |
| Amazon Comprehend PII detection | English and Spanish. See [Languages supported in Amazon Comprehend](https://docs.aws.amazon.com/comprehend/latest/dg/supported-languages.html). |

In the language test, the built-in entities masked the name, phone number, and address in all three template sentences for English, Hinglish, Hindi, Tamil, and Bengali. Tamil and Bengali aren't listed for sensitive information filters, so treat those results as a starting point for your own tests. Test the languages and phrasing your users write in.

The function routes text to Amazon Comprehend by script, not by language detection. In testing, `DetectDominantLanguage` didn't identify a Hinglish sample as Hindi.

Guardrails regex filters use ASCII digit classes, so the function converts Indian-script digits (Devanagari, Bengali, Tamil, and others) to ASCII first. The built-in phone entity masks Devanagari digits without conversion.

Guardrails built-in bank account entities are `US_BANK_ACCOUNT_NUMBER` and `INTERNATIONAL_BANK_ACCOUNT_NUMBER`. No India bank account entity exists, so a 12-digit Indian account number is masked only if it matches the Aadhaar pattern, with the wrong label.

## Optional check-digit validator

A regex can't tell two same-length numbers apart. A 12-digit bank account matches the Aadhaar pattern, and a spaced card number produces `{IN_AADHAAR}{IN_VID}`. Deploy with `-c enableCheckDigitValidator=true` to relabel these after the guardrail call:

- A 12-digit `{IN_AADHAAR}` match that fails the configured checksum becomes `{NUMBER}`.
- An adjacent `{IN_AADHAAR}{IN_VID}` pair on one 16-digit span becomes `{CARD_NUMBER}` if it passes Luhn, otherwise `{IN_VID}`.

The validator reads the original matched values from the guardrail trace and ApplyGuardrail assessments, in memory only. Turning it on makes the function request the trace for every call, and model invocation logging then records that trace, including unmasked values, in the log group. Keep it off unless you need the labels.

The Aadhaar checksum is configurable (`aadhaarChecksum`). Confirm the algorithm against UIDAI documentation before you rely on it.

To keep `{EMAIL}` and `{IN_UPI_ID}` labels distinct, deploy with `-c useRestrictedUpi=true` and list your payment handles in `config/upi_handles.yaml`.

## Residency and safeguard tiers

The guardrail is created in ap-south-1 with no `crossRegionConfig`, so guardrail cross-Region inference stays off. The `apac.guardrail.v1:0` guardrail profile would route from ap-south-1 to Mumbai, Osaka, Seoul, Singapore, Sydney, and Tokyo. See [cross-Region guardrail inference](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-cross-region-support.html).

This sample configures only a sensitive information policy, so no safeguard tier applies. Content filters, prompt attacks, denied topics, and contextual grounding checks offer Classic and Standard [safeguard tiers](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-tiers.html). Standard uses guardrail cross-Region inference and supports Hindi. Classic stays in-Region and supports English, French, and Spanish. If you add those policies, weigh residency against language coverage.

The model ID uses the `in.` geographic inference profile, which routes between ap-south-1 and ap-south-2. AWS CloudTrail records `additionalEventData.inferenceRegion` on Converse events.

## Cost

As of this writing, the [Amazon Bedrock pricing](https://aws.amazon.com/bedrock/pricing/) page lists guardrail regex filters as free and charges for built-in entity detection for each text unit. Model inference, Amazon Comprehend, Lambda, API Gateway, CloudWatch Logs (including data protection), and AWS KMS keys also incur charges. Check current pricing before you deploy.

## Security

- The API uses `AWS_IAM` authorization. No method is unauthenticated, and no context value adds one. The stage has throttling and access logs without request or response bodies.
- The function role can call `bedrock:InvokeModel` only with the numbered guardrail version, through the `bedrock:GuardrailIdentifier` condition key and an explicit Deny. See [Enforce the use of specific guardrails in model inference requests](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-permissions-id.html). The role also has `bedrock:ApplyGuardrail` on the guardrail, `kms:Decrypt` on the guardrail key, and the two Comprehend PII actions. Those Comprehend actions don't support resource-level permissions, so they use `*`.
- Guardrail traces and ApplyGuardrail assessments hold original values. The guardrail trace is off by default, the function drops it before responding, and the function never logs prompts, responses, tool payloads, traces, or assessments.
- Model invocation logging records the original request in the `input` field. The log group uses a customer managed KMS key, a deliberate retention period, and a data protection policy that masks Aadhaar, VID, and PAN values at ingestion. Rule 6(1)(e) of the DPDP Rules describes keeping logs for one year, which is why the default retention is 365 days.
- Attach the `LogReaderNoUnmask` managed policy to principals that read the logs. It explicitly denies `logs:Unmask`. For break-glass access, review and attach `docs/policies/log-unmask-break-glass.json` (not attached by the stacks).
- All test data is synthetic. A pre-commit hook and the CI workflow fail on any 12-digit Aadhaar-like number that passes the Verhoeff check. Install the hook with `pre-commit install`.
- `cdk synth` runs the cdk-nag AWS Solutions checks. Each acknowledged rule has a written reason in the stack code.

## Clean up

With the default `retainData=false`, `cdk destroy --all` removes the stacks in reverse order. The KMS keys are scheduled for deletion with a 7-day pending window, and the invocation logging configuration is removed only if this stack created it and it still points to this stack's log group. If you deployed with `overwriteInvocationLogging=true`, the configuration you replaced is restored instead. Guardrail versions from earlier policy changes are deleted with the guardrail.

```bash
cdk destroy --all
```

API Gateway's account-level CloudWatch role is retained, because other APIs in the account might use it.

If you deployed with `-c retainData=true`, or created resources manually, run the remaining commands from the post:

```bash
# Delete only if you created it; this configuration is account and Region wide
aws bedrock delete-model-invocation-logging-configuration --region ap-south-1
aws bedrock delete-guardrail --guardrail-identifier "$GUARDRAIL_ID" --region ap-south-1
aws logs delete-log-group --log-group-name "$LOG_GROUP_NAME" --region ap-south-1
aws kms schedule-key-deletion --key-id "$KMS_KEY_ID" --pending-window-in-days 7 --region ap-south-1
```

With `retainData=true`, the retained resources are the three KMS keys and the invocation, function, and API access log groups. Repeat the log group and key commands for each.

## Security issue notifications

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
