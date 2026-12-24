<!--
  Keep the title and badges OUTSIDE the centered <div>: the Terraform Registry's markdown renderer
  does not parse markdown inside an HTML block, so a # heading or [![badge]] in the div renders as
  literal text on the registry. Only the logo (HTML) goes in the div.
-->
<div align="center">
  <a href="https://libredevops.org">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
      <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="300">
    </picture>
  </a>
</div>

# Terraform Azure Sentinel Alert Rule

All eight Microsoft Sentinel analytics rule kinds, validated at plan against the rules ARM
enforces at apply.

[![CI](https://github.com/libre-devops/terraform-azurerm-sentinel-alert-rule/actions/workflows/ci.yml/badge.svg)](https://github.com/libre-devops/terraform-azurerm-sentinel-alert-rule/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/libre-devops/terraform-azurerm-sentinel-alert-rule?sort=semver&label=release)](https://github.com/libre-devops/terraform-azurerm-sentinel-alert-rule/releases/latest)
[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)
[![License](https://img.shields.io/github/license/libre-devops/terraform-azurerm-sentinel-alert-rule)](./LICENSE)

---

## Overview

One module for the whole analytics rule surface, one map per kind:

- **Scheduled and NRT rules, full surface.** KQL query, timing, trigger threshold, suppression,
  MITRE tactics and techniques, entity mappings (types and the 1-to-3 field mapping limit
  validated), sentinel entity mappings, alert details overrides (dynamic property names
  validated), event grouping, and incident creation with grouping. NRT's required event grouping
  is required in the type, not discovered at apply.
- **Microsoft security incident rules** with the documented product filter enum.
- **Fusion, MLBA, and anomaly rules.** Fusion source and sub-type tuning (Sentinel pre-enables
  `BuiltInFusion` on every new workspace, so managing Fusion usually means importing, which the
  docs and example spell out), machine learning behavior analytics rules from their template
  GUIDs, built-in anomaly rules (enable, disable, Production or Flighting), and duplicated anomaly
  rules with tuned observations.
- **Checks for the quiet failures.** Suppression enabled without a duration (the provider
  silently defaults PT5H) and incident grouping configured under `create_incident_enabled =
  false` (dead configuration) are flagged.
- **Composable outputs.** Per-kind maps plus one flat `<kind>/<label>` id map and zipmap, ready
  to feed metadata `parent_id` or automation rule conditions.
- **Explicit onboarding dependency.** `workspace_id` accepts the sentinel module's
  `onboarding_id` (or a plain workspace id) and parses the workspace id back out of it.

Requires Terraform >= 1.17 and azurerm >= 5.0. Pairs with
[`libre-devops/sentinel/azurerm`](https://registry.terraform.io/modules/libre-devops/sentinel/azurerm/latest),
which owns the workspace onboarding.

## Usage

```hcl
module "sentinel" {
  source  = "libre-devops/sentinel/azurerm"
  version = "~> 5.0"

  workspace_id = module.log_analytics.workspace_ids["log-ldo-uks-prd-001"]
}

module "sentinel_alert_rule" {
  source  = "libre-devops/sentinel-alert-rule/azurerm"
  version = "~> 5.0"

  workspace_id = module.sentinel.onboarding_id

  scheduled_alert_rules = {
    "brute-force-signin" = {
      query    = "SigninLogs | where ResultType == 50126 | summarize count() by UserPrincipalName, IPAddress, bin(TimeGenerated, 5m) | where count_ > 20"
      severity = "High"
      tactics  = ["CredentialAccess"]

      entity_mappings = [
        {
          entity_type    = "Account"
          field_mappings = [{ column_name = "UserPrincipalName", identifier = "FullName" }]
        },
      ]

      event_grouping = { aggregation_method = "AlertPerResult" }
      incident       = { create_incident_enabled = true }
    }
  }

  ms_security_incident_alert_rules = {
    "defender-cloud-incidents" = {
      product_filter  = "Azure Security Center"
      severity_filter = ["High", "Medium"]
    }
  }
}
```

## Examples

- [`examples/minimal`](./examples/minimal) - one scheduled rule on a freshly onboarded workspace.
- [`examples/complete`](./examples/complete) - scheduled, NRT, Microsoft security incident, and
  both anomaly kinds live; Fusion and MLBA present behind flags (each un-appliable on a bare CI
  workspace for documented reasons).

## Terraform policy

[`policies`](./policies) holds [Terraform policies](https://developer.hashicorp.com/terraform/policy) for
the resources this module manages. In an HCP Terraform or Terraform Enterprise policy set they check
every plan, whichever module or resource block a resource comes from.

| Policy | Resource | What it asks for |
|--------|----------|------------------|
| `scheduled_rule_enabled` | `azurerm_sentinel_alert_rule_scheduled` | Set enabled to true, so that the rule runs. A disabled rule is there in the list but detects nothing. Ignore this while the rule is switched off on purpose, for example to tune it. |
| `scheduled_rule_creates_incidents` | `azurerm_sentinel_alert_rule_scheduled` | Set `create_incident_enabled` to true in the incident block, so that the alerts reach the incident queue. The Defender portal does not show the alerts of a rule that creates no incidents. Ignore this if the rule only collects information for later analysis. |
| `nrt_rule_enabled` | `azurerm_sentinel_alert_rule_nrt` | Set enabled to true, so that the rule runs. A disabled rule is there in the list but detects nothing. Ignore this while the rule is switched off on purpose, for example to tune it. |
| `nrt_rule_creates_incidents` | `azurerm_sentinel_alert_rule_nrt` | Set `create_incident_enabled` to true in the incident block, so that the alerts reach the incident queue. The Defender portal does not show the alerts of a rule that creates no incidents. Ignore this if the rule only collects information for later analysis. |

They warn and never stop a run, and the module works the same without them. To use them, copy the
folder at a release tag into the repository behind your policy set, and raise `enforcement_level` on
the ones that should stop a run. They need Terraform 1.17 or later. `just policy` checks them with
[`tfpolicy`](https://developer.hashicorp.com/terraform/policy/install), and the
[Terraform policy standards](https://libredevops.org/docs/documents/terraform-policy-standards) say how
they are written.

## Developing

Local work needs **PowerShell 7+** and **[`just`](https://github.com/casey/just)**, because the recipes
wrap the [LibreDevOpsHelpers](https://www.powershellgallery.com/packages/LibreDevOpsHelpers)
PowerShell module (the same engine the `libre-devops/terraform-azure` action runs in CI). Install
just with `brew install just`, or `uv tool add rust-just` then `uv run just <recipe>`.

Run `just` to list recipes: `just update-ldo-pwsh` (install or force-update LibreDevOpsHelpers from
PSGallery), `just validate`, `just scan` (Trivy only), `just pwsh-analyze` (PSScriptAnalyzer only),
`just plan`, `just apply`, `just destroy`, `just e2e`, `just test`, `just policy` (the Terraform
policies and their tests; needs tfpolicy), and `just docs` (the plan/apply/destroy recipes mirror
the action, including the storage firewall dance; `just e2e` applies an example then always
destroys it, defaulting to `minimal`, so nothing is left running). Releasing is also `just`:
`just increment-release [patch|minor|major]` bumps, tags, and publishes a GitHub release, and the
Terraform Registry picks up the tag.

## Security scan exceptions

This module is scanned with [Trivy](https://github.com/aquasecurity/trivy); HIGH and CRITICAL
findings fail the build. Any waiver is a deliberate, reviewed decision, never a way to quiet a
finding that should be fixed. Waivers live in a `.trivyignore.yaml` (the machine-applied source of
truth, passed to Trivy with `--ignorefile`) and are mirrored in a table here so the reason is
auditable.

There are currently **no exceptions**: the module and its examples scan clean.

## Reference

The Requirements, Providers, Inputs, Outputs, and Resources below are generated by `terraform-docs`.
