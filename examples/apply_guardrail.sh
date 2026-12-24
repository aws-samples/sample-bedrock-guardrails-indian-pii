#!/usr/bin/env bash
# Verify the deployed guardrail with the ApplyGuardrail API.
# Expected output: "Fake Aadhaar {IN_AADHAAR}, fake PAN {IN_PAN}"
set -euo pipefail

REGION="${AWS_REGION:-ap-south-1}"
outputs() {
  aws cloudformation describe-stacks --stack-name GuardrailStack --region "$REGION" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}
GUARDRAIL_ID="${GUARDRAIL_ID:-$(outputs GuardrailId)}"
GUARDRAIL_VERSION="${GUARDRAIL_VERSION:-$(outputs GuardrailVersion)}"

aws bedrock-runtime apply-guardrail \
  --guardrail-identifier "$GUARDRAIL_ID" \
  --guardrail-version "$GUARDRAIL_VERSION" \
  --source INPUT \
  --content '[{"text":{"text":"Fake Aadhaar 2345 6789 0123, fake PAN ABCPE1234F"}}]' \
  --region "$REGION" \
  --query "outputs[0].text" --output text
