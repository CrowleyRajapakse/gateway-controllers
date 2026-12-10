# Backup: dynamic-endpoint v1.1 with expression routing (#414), and the custom policy

This branch keeps wso2/gateway-controllers#414 as it was at `552f14e8e`. After the demo on
2026-12-10 the reviewers decided that choosing a Backend per request is offered only as a custom
policy, not in the built-in dynamic-endpoint policy. It is not meant to be merged.

- **#414 (unchanged on this branch):** dynamic-endpoint v1.1 with `targetUpstream`,
  `backendExpression`, `availableBackends` (names and name patterns), `onNoMatch` and
  `backendKeyExpression` for templated Backends, its unit tests, its integration scenarios in
  `policies/dynamic-endpoint/it/features/dynamic_endpoint.feature`, and the v1.1 docs.
- **`policies/dynamic-backend-router/` (added here):** the same policy under its own name,
  `dynamic-backend-router` v1.0.0, with its own Go module and package, so a customer can build it
  into a gateway next to the built-in dynamic-endpoint. Its `README.md` says how. It needs the
  policy SDK `sdk/core` v0.6.0 or later (wso2/api-platform#4264).

The built-in dynamic-endpoint v1.1 now has only `targetUpstream`, which can also name a Backend
(branch `feature/dynamic-endpoint-global-backends`).

## What the built-in policy's PR left out

- `policies/dynamic-endpoint/expression.go` and the expression, allowlist, `onNoMatch` and key
  code in `dynamicendpoint.go`, with their tests in `dynamicendpoint_test.go`.
- `policy-definition.yaml`: the `backendExpression`, `availableBackends`, `backendKeyExpression`
  and `onNoMatch` parameters.
- `it/features/dynamic_endpoint.feature`: the scenarios for expressions (allowlists and
  patterns, `onNoMatch`, request context), templated Backends (by header, by subscription plan)
  and `availableBackends` with a templated Backend; `it/resources/expected-error-responses/
  dynamic-endpoint-no-backend.json`; the `remove-headers` and `subscription-validation`
  companions in `it/suite_test.go`.
- `tests/it/common`: subscription and subscription-plan cleanup.
- `docs/dynamic-endpoint/v1.1/`: the expression, templated and error-response sections and
  Examples 3 to 6; `docs/error-codes.md` and `.claude/rules/policy-fault-reporting.md`.

## Restoring

    git checkout backup/dynamic-backend-router -- <path>
