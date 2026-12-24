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

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.17.0, < 2.0.0 |
| <a name="requirement_azurerm"></a> [azurerm](#requirement\_azurerm) | >= 5.0.0, < 6.0.0 |

## Providers

| Name | Version |
| ---- | ------- |
| <a name="provider_azurerm"></a> [azurerm](#provider\_azurerm) | >= 5.0.0, < 6.0.0 |

## Modules

No modules.

## Resources

| Name | Type |
| ---- | ---- |
| [azurerm_sentinel_alert_rule_anomaly_built_in.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/sentinel_alert_rule_anomaly_built_in) | resource |
| [azurerm_sentinel_alert_rule_anomaly_duplicate.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/sentinel_alert_rule_anomaly_duplicate) | resource |
| [azurerm_sentinel_alert_rule_fusion.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/sentinel_alert_rule_fusion) | resource |
| [azurerm_sentinel_alert_rule_machine_learning_behavior_analytics.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/sentinel_alert_rule_machine_learning_behavior_analytics) | resource |
| [azurerm_sentinel_alert_rule_ms_security_incident.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/sentinel_alert_rule_ms_security_incident) | resource |
| [azurerm_sentinel_alert_rule_nrt.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/sentinel_alert_rule_nrt) | resource |
| [azurerm_sentinel_alert_rule_scheduled.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/sentinel_alert_rule_scheduled) | resource |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_anomaly_built_in_alert_rules"></a> [anomaly\_built\_in\_alert\_rules](#input\_anomaly\_built\_in\_alert\_rules) | Built-in anomaly rules keyed by a label. Identify the rule by its name or display\_name (one is<br/>required). These cannot be created or deleted, only enabled, disabled, and switched between<br/>Production and Flighting modes; destroying one disables it. | <pre>map(object({<br/>    mode    = string<br/>    enabled = optional(bool, true)<br/><br/>    name         = optional(string)<br/>    display_name = optional(string)<br/>  }))</pre> | `{}` | no |
| <a name="input_anomaly_duplicate_alert_rules"></a> [anomaly\_duplicate\_alert\_rules](#input\_anomaly\_duplicate\_alert\_rules) | Duplicated anomaly rules keyed by a label that doubles as the display name unless display\_name is<br/>set: a copy of a built-in anomaly rule (by its id) whose observations you tune. Unspecified<br/>observations inherit from the built-in rule. | <pre>map(object({<br/>    built_in_rule_id = string<br/>    mode             = string<br/><br/>    display_name = optional(string)<br/>    enabled      = optional(bool, true)<br/><br/>    multi_select_observations = optional(list(object({<br/>      name   = string<br/>      values = list(string)<br/>    })), [])<br/><br/>    single_select_observations = optional(list(object({<br/>      name  = string<br/>      value = string<br/>    })), [])<br/><br/>    prioritized_exclude_observations = optional(list(object({<br/>      name       = string<br/>      prioritize = optional(string)<br/>      exclude    = optional(string)<br/>    })), [])<br/><br/>    threshold_observations = optional(list(object({<br/>      name  = string<br/>      value = string<br/>    })), [])<br/>  }))</pre> | `{}` | no |
| <a name="input_fusion_alert_rules"></a> [fusion\_alert\_rules](#input\_fusion\_alert\_rules) | Fusion (advanced multistage attack detection) rules keyed by name. Sentinel enables a Fusion rule<br/>by default on new workspaces, so managing one here usually means importing or tuning source<br/>signals rather than net-new creation; most workspaces carry exactly one. | <pre>map(object({<br/>    alert_rule_template_guid = string<br/><br/>    enabled = optional(bool, true)<br/><br/>    sources = optional(list(object({<br/>      name    = string<br/>      enabled = optional(bool, true)<br/><br/>      sub_types = optional(list(object({<br/>        name               = string<br/>        severities_allowed = list(string)<br/>        enabled            = optional(bool, true)<br/>      })), [])<br/>    })), [])<br/>  }))</pre> | `{}` | no |
| <a name="input_mlba_alert_rules"></a> [mlba\_alert\_rules](#input\_mlba\_alert\_rules) | Machine learning behavior analytics rules keyed by name: built-in ML detections enabled from their alert rule template GUID (find them in the workspace's alert rule templates). | <pre>map(object({<br/>    alert_rule_template_guid = string<br/><br/>    enabled = optional(bool, true)<br/>  }))</pre> | `{}` | no |
| <a name="input_ms_security_incident_alert_rules"></a> [ms\_security\_incident\_alert\_rules](#input\_ms\_security\_incident\_alert\_rules) | Microsoft security incident-creation rules keyed by name (the key doubles as the display name<br/>unless display\_name is set): they surface alerts from other Microsoft security products as<br/>Sentinel incidents, filtered by severity and optionally by alert display name. | <pre>map(object({<br/>    product_filter  = string<br/>    severity_filter = list(string)<br/><br/>    name                        = optional(string)<br/>    display_name                = optional(string)<br/>    description                 = optional(string)<br/>    enabled                     = optional(bool, true)<br/>    alert_rule_template_guid    = optional(string)<br/>    display_name_filter         = optional(list(string))<br/>    display_name_exclude_filter = optional(list(string))<br/>  }))</pre> | `{}` | no |
| <a name="input_nrt_alert_rules"></a> [nrt\_alert\_rules](#input\_nrt\_alert\_rules) | Near-real-time (NRT) analytics rules keyed by name; the key doubles as the display name unless<br/>display\_name is set. The same surface as scheduled rules minus query timing and trigger threshold<br/>(NRT rules run on every event); event\_grouping is required (the provider enforces it). | <pre>map(object({<br/>    query    = string<br/>    severity = string<br/><br/>    name                        = optional(string)<br/>    display_name                = optional(string)<br/>    description                 = optional(string)<br/>    enabled                     = optional(bool, true)<br/>    alert_rule_template_guid    = optional(string)<br/>    alert_rule_template_version = optional(string)<br/>    custom_details              = optional(map(string))<br/>    suppression_duration        = optional(string)<br/>    suppression_enabled         = optional(bool)<br/>    tactics                     = optional(list(string))<br/>    techniques                  = optional(list(string))<br/><br/>    alert_details_override = optional(list(object({<br/>      description_format   = optional(string)<br/>      display_name_format  = optional(string)<br/>      severity_column_name = optional(string)<br/>      tactics_column_name  = optional(string)<br/><br/>      dynamic_properties = optional(list(object({<br/>        name  = string<br/>        value = string<br/>      })), [])<br/>    })), [])<br/><br/>    entity_mappings = optional(list(object({<br/>      entity_type = string<br/><br/>      field_mappings = list(object({<br/>        column_name = string<br/>        identifier  = string<br/>      }))<br/>    })), [])<br/><br/>    sentinel_entity_mappings = optional(list(object({<br/>      column_name = string<br/>    })), [])<br/><br/>    event_grouping = object({<br/>      aggregation_method = string<br/>    })<br/><br/>    incident = optional(object({<br/>      create_incident_enabled = bool<br/><br/>      grouping = optional(object({<br/>        enabled                 = optional(bool)<br/>        entity_matching_method  = optional(string)<br/>        lookback_duration       = optional(string)<br/>        reopen_closed_incidents = optional(bool)<br/>        by_entities             = optional(list(string))<br/>        by_alert_details        = optional(list(string))<br/>        by_custom_details       = optional(list(string))<br/>      }))<br/>    }))<br/>  }))</pre> | `{}` | no |
| <a name="input_scheduled_alert_rules"></a> [scheduled\_alert\_rules](#input\_scheduled\_alert\_rules) | Scheduled (KQL) analytics rules keyed by name; the key doubles as the display name unless<br/>display\_name is set. The full provider surface is exposed: query timing, trigger threshold,<br/>suppression, MITRE tactics and techniques, entity mappings, alert details overrides, event<br/>grouping, and incident creation with grouping. Set name to give the rule a distinct Azure id from<br/>its logical key (for example a random uuid), so a destroy then re-apply uses a fresh id and dodges<br/>Sentinel's deleted-rule-id tombstone; display\_name still defaults to the key. | <pre>map(object({<br/>    query    = string<br/>    severity = string<br/><br/>    name                        = optional(string)<br/>    display_name                = optional(string)<br/>    description                 = optional(string)<br/>    enabled                     = optional(bool, true)<br/>    alert_rule_template_guid    = optional(string)<br/>    alert_rule_template_version = optional(string)<br/>    custom_details              = optional(map(string))<br/>    query_frequency             = optional(string)<br/>    query_period                = optional(string)<br/>    suppression_duration        = optional(string)<br/>    suppression_enabled         = optional(bool)<br/>    tactics                     = optional(list(string))<br/>    techniques                  = optional(list(string))<br/>    trigger_operator            = optional(string)<br/>    trigger_threshold           = optional(number)<br/><br/>    alert_details_override = optional(list(object({<br/>      description_format   = optional(string)<br/>      display_name_format  = optional(string)<br/>      severity_column_name = optional(string)<br/>      tactics_column_name  = optional(string)<br/><br/>      dynamic_properties = optional(list(object({<br/>        name  = string<br/>        value = string<br/>      })), [])<br/>    })), [])<br/><br/>    entity_mappings = optional(list(object({<br/>      entity_type = string<br/><br/>      field_mappings = list(object({<br/>        column_name = string<br/>        identifier  = string<br/>      }))<br/>    })), [])<br/><br/>    sentinel_entity_mappings = optional(list(object({<br/>      column_name = string<br/>    })), [])<br/><br/>    event_grouping = optional(object({<br/>      aggregation_method = string<br/>    }))<br/><br/>    incident = optional(object({<br/>      create_incident_enabled = bool<br/><br/>      grouping = optional(object({<br/>        enabled                 = optional(bool)<br/>        entity_matching_method  = optional(string)<br/>        lookback_duration       = optional(string)<br/>        reopen_closed_incidents = optional(bool)<br/>        by_entities             = optional(list(string))<br/>        by_alert_details        = optional(list(string))<br/>        by_custom_details       = optional(list(string))<br/>      }))<br/>    }))<br/>  }))</pre> | `{}` | no |
| <a name="input_workspace_id"></a> [workspace\_id](#input\_workspace\_id) | The workspace the alert rules land in. Accepts either the Log Analytics workspace id or, better,<br/>the sentinel module's onboarding\_id (an onboardingStates id): the workspace id is parsed back out<br/>of it, and taking the onboarding id makes the Sentinel onboarding dependency explicit. | `string` | n/a | yes |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_alert_rule_ids"></a> [alert\_rule\_ids](#output\_alert\_rule\_ids) | One flat map of every rule created, keyed <kind>/<label>, to its id. |
| <a name="output_alert_rule_ids_zipmap"></a> [alert\_rule\_ids\_zipmap](#output\_alert\_rule\_ids\_zipmap) | One flat map of every rule created, keyed <kind>/<label>, to { name, id }, for easy composition (metadata parent\_id, for example). |
| <a name="output_anomaly_built_in_alert_rules"></a> [anomaly\_built\_in\_alert\_rules](#output\_anomaly\_built\_in\_alert\_rules) | Map of built-in anomaly rule label to the full rule object. |
| <a name="output_anomaly_duplicate_alert_rules"></a> [anomaly\_duplicate\_alert\_rules](#output\_anomaly\_duplicate\_alert\_rules) | Map of duplicated anomaly rule label to the full rule object. |
| <a name="output_fusion_alert_rules"></a> [fusion\_alert\_rules](#output\_fusion\_alert\_rules) | Map of fusion rule label to a curated rule object (the provider's name attribute is deprecated, so the full object is not exported). |
| <a name="output_mlba_alert_rules"></a> [mlba\_alert\_rules](#output\_mlba\_alert\_rules) | Map of machine learning behavior analytics rule name to the full rule object. |
| <a name="output_ms_security_incident_alert_rules"></a> [ms\_security\_incident\_alert\_rules](#output\_ms\_security\_incident\_alert\_rules) | Map of Microsoft security incident rule name to the full rule object. |
| <a name="output_nrt_alert_rules"></a> [nrt\_alert\_rules](#output\_nrt\_alert\_rules) | Map of NRT rule name to the full rule object. |
| <a name="output_scheduled_alert_rules"></a> [scheduled\_alert\_rules](#output\_scheduled\_alert\_rules) | Map of scheduled rule name to the full rule object. |
| <a name="output_workspace_id"></a> [workspace\_id](#output\_workspace\_id) | The Log Analytics workspace id the rules landed in (parsed from an onboarding id when one was given). |
<!-- END_TF_DOCS -->
