<!--
  Header for the complete example README. Edit this file, then run `just docs`
  (or ./Sort-LdoTerraform.ps1 -IncludeExamples) to regenerate the section between the markers.
  The example's main.tf is embedded into the README automatically (see .terraform-docs.yml).
-->
<div align="center">
  <a href="https://libredevops.org">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
      <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="200">
    </picture>
  </a>
</div>

# Complete example

Every feature of the module. A full-surface scheduled rule, an NRT rule, a Microsoft security
incident rule, a built-in anomaly rule switched to Flighting, and a duplicated anomaly rule with a
tuned threshold run live; the Fusion rule (Sentinel pre-enables BuiltInFusion on every workspace)
and an MLBA rule (its templates need connector data first) are present behind flags. Run it with `just e2e complete`,
which applies the stack then always destroys it.

[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)

<!-- BEGIN_TF_DOCS -->
## Example configuration

```hcl
# Every feature of the module. Live by default: a full-surface scheduled rule, an NRT rule, a
# Microsoft security incident rule, a built-in anomaly rule switched to Flighting, and a duplicated
# anomaly rule with a tuned threshold. Gated off by default (set the flags to try them): the Fusion
# rule (Sentinel already enables BuiltInFusion on every new workspace, so managing it means
# importing or racing the service default) and an MLBA rule (its templates only appear once the
# matching connector feeds data). Applied then destroyed in one CI run.
locals {
  location = lookup(var.regions, var.loc, "uksouth")
  rg_name  = "rg-${var.short}-${var.loc}-${terraform.workspace}-002"
  law_name = "log-${var.short}-${var.loc}-${terraform.workspace}-002"

  # "Attempted user account bruteforce": a built-in anomaly rule present on every onboarded
  # workspace; its GUID is a global template id, stable across workspaces (verified live).
  bruteforce_anomaly_guid = "ffe3625d-a933-4f63-b192-7e6ebf3be5fb"
}

module "tags" {
  source  = "libre-devops/tags/azurerm"
  version = "~> 4.0"

  cost_centre     = "1888/67"
  owner           = "platform@example.com"
  deployed_branch = var.deployed_branch
  deployed_repo   = var.deployed_repo
  additional_tags = { Application = "terraform-azurerm-sentinel-alert-rule" }
}

module "rg" {
  source  = "libre-devops/rg/azurerm"
  version = "~> 5.0"

  resource_groups = [{ name = local.rg_name, location = local.location, tags = module.tags.tags }]
}

module "log_analytics" {
  source  = "libre-devops/log-analytics-workspace/azurerm"
  version = "~> 5.0"

  resource_group_id = module.rg.ids[local.rg_name]
  location          = local.location
  tags              = module.tags.tags

  log_analytics_workspaces = { (local.law_name) = {} }
}

module "sentinel" {
  source  = "libre-devops/sentinel/azurerm"
  version = "~> 5.0"

  workspace_id = module.log_analytics.workspace_ids[local.law_name]
}

module "sentinel_alert_rule" {
  source = "../../"

  workspace_id = module.sentinel.onboarding_id

  scheduled_alert_rules = {
    # The full scheduled surface: timing, trigger, suppression, MITRE mapping, entity mappings,
    # alert details override, per-result alerts, and incident creation grouped by account.
    "brute-force-signin" = {
      query    = "SigninLogs | where ResultType == 50126 | summarize count() by UserPrincipalName, IPAddress, bin(TimeGenerated, 5m) | where count_ > 20"
      severity = "High"

      description          = "More than 20 failed sign-ins for one account from one IP inside five minutes."
      query_frequency      = "PT30M"
      query_period         = "PT1H"
      trigger_operator     = "GreaterThan"
      trigger_threshold    = 0
      suppression_enabled  = true
      suppression_duration = "PT2H"
      tactics              = ["CredentialAccess", "InitialAccess"]
      techniques           = ["T1110"]
      custom_details       = { FailedAttempts = "count_" }

      alert_details_override = [
        {
          display_name_format = "Brute force against {{UserPrincipalName}}"
          description_format  = "{{count_}} failures from {{IPAddress}}"
        }
      ]

      entity_mappings = [
        {
          entity_type    = "Account"
          field_mappings = [{ column_name = "UserPrincipalName", identifier = "FullName" }]
        },
        {
          entity_type    = "IP"
          field_mappings = [{ column_name = "IPAddress", identifier = "Address" }]
        },
      ]

      event_grouping = { aggregation_method = "AlertPerResult" }

      incident = {
        create_incident_enabled = true
        grouping = {
          entity_matching_method = "Selected"
          by_entities            = ["Account"]
          lookback_duration      = "PT6H"
        }
      }
    }
  }

  nrt_alert_rules = {
    # Near-real-time: fires on every matching event; event_grouping is required on NRT rules.
    "admin-role-change" = {
      query    = "AuditLogs | where OperationName == \"Add member to role\" | extend Target = tostring(TargetResources[0].userPrincipalName)"
      severity = "Medium"

      description = "A member was added to a privileged role."
      tactics     = ["PrivilegeEscalation", "Persistence"]

      entity_mappings = [
        {
          entity_type    = "Account"
          field_mappings = [{ column_name = "Target", identifier = "FullName" }]
        },
      ]

      event_grouping = { aggregation_method = "SingleAlert" }
      incident       = { create_incident_enabled = true }
    }
  }

  ms_security_incident_alert_rules = {
    # Surface Defender for Cloud alerts as Sentinel incidents, high and medium only.
    "defender-cloud-incidents" = {
      product_filter  = "Azure Security Center"
      severity_filter = ["High", "Medium"]
      description     = "Promote Defender for Cloud alerts into Sentinel incidents."
    }
  }

  anomaly_built_in_alert_rules = {
    # Tune a built-in anomaly rule (they cannot be created or deleted, only tuned; a destroy
    # disables it, which is fine on this disposable workspace).
    "account-bruteforce-anomaly" = {
      display_name = "Attempted user account bruteforce"
      mode         = "Flighting"
    }
  }

  anomaly_duplicate_alert_rules = {
    # A tuned copy of the same built-in rule: duplicates run alongside the original, so the
    # threshold can be trialled without touching production behaviour.
    "account-bruteforce-tuned" = {
      built_in_rule_id = "${module.log_analytics.workspace_ids[local.law_name]}/providers/Microsoft.SecurityInsights/securityMLAnalyticsSettings/${local.bruteforce_anomaly_guid}"
      mode             = "Flighting"

      threshold_observations = [{ name = "Score", value = "0.9" }]
    }
  }

  # Gated: Sentinel pre-enables BuiltInFusion on every new workspace, so a net-new create
  # conflicts; enable this only against a workspace where you manage Fusion yourself (usually via
  # import). The template GUID is the global Advanced Multistage Attack Detection template. The
  # gate rides through a filtered for instead of a ternary (conditional branches must unify types).
  fusion_alert_rules = merge([for m in [{
    "advanced-multistage-attack" = {
      alert_rule_template_guid = "f71aba3d-28fb-450b-b192-4e76a83015c8"

      sources = [
        {
          name = "Alert providers"
          sub_types = [
            { name = "Azure Active Directory Identity Protection", severities_allowed = ["High", "Medium", "Low", "Informational"] },
          ]
        },
      ]
    }
  }] : m if var.enable_fusion_rule]...)

  # Gated: MLBA templates (anomalous SSH or RDP login detection) only appear in a workspace once
  # the Syslog or SecurityEvents connector is feeding it, so a bare CI workspace cannot apply this.
  mlba_alert_rules = merge([for m in [{
    "anomalous-ssh-login" = {
      alert_rule_template_guid = var.mlba_template_guid
    }
  }] : m if var.enable_mlba_rule]...)
}
```

## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.17.0, < 2.0.0 |
| <a name="requirement_azurerm"></a> [azurerm](#requirement\_azurerm) | >= 5.0.0, < 6.0.0 |

## Providers

No providers.

## Modules

| Name | Source | Version |
| ---- | ------ | ------- |
| <a name="module_log_analytics"></a> [log\_analytics](#module\_log\_analytics) | libre-devops/log-analytics-workspace/azurerm | ~> 5.0 |
| <a name="module_rg"></a> [rg](#module\_rg) | libre-devops/rg/azurerm | ~> 5.0 |
| <a name="module_sentinel"></a> [sentinel](#module\_sentinel) | libre-devops/sentinel/azurerm | ~> 5.0 |
| <a name="module_sentinel_alert_rule"></a> [sentinel\_alert\_rule](#module\_sentinel\_alert\_rule) | ../../ | n/a |
| <a name="module_tags"></a> [tags](#module\_tags) | libre-devops/tags/azurerm | ~> 4.0 |

## Resources

No resources.

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_deployed_branch"></a> [deployed\_branch](#input\_deployed\_branch) | Git branch the deployment came from. Auto-filled in CI from TF\_VAR\_deployed\_branch. | `string` | `""` | no |
| <a name="input_deployed_repo"></a> [deployed\_repo](#input\_deployed\_repo) | Repository URL the deployment came from. Auto-filled in CI from TF\_VAR\_deployed\_repo. | `string` | `""` | no |
| <a name="input_enable_fusion_rule"></a> [enable\_fusion\_rule](#input\_enable\_fusion\_rule) | Manage the Fusion rule. Off by default: Sentinel pre-enables BuiltInFusion on every new workspace, so a net-new create conflicts (import it instead on real workspaces). | `bool` | `false` | no |
| <a name="input_enable_mlba_rule"></a> [enable\_mlba\_rule](#input\_enable\_mlba\_rule) | Create the MLBA rule. Off by default: MLBA templates only exist in workspaces already fed by the matching connector. | `bool` | `false` | no |
| <a name="input_loc"></a> [loc](#input\_loc) | Outfix: short Azure region code used in resource names (for example uks). | `string` | `"uks"` | no |
| <a name="input_mlba_template_guid"></a> [mlba\_template\_guid](#input\_mlba\_template\_guid) | The MLBA alert rule template GUID to enable when enable\_mlba\_rule is true (read it from your workspace's alert rule templates). | `string` | `"fa118b98-de46-4e94-87f9-8e6d5060b60b"` | no |
| <a name="input_regions"></a> [regions](#input\_regions) | Map of short region codes to Azure region slugs. | `map(string)` | <pre>{<br/>  "eus": "eastus",<br/>  "euw": "westeurope",<br/>  "uks": "uksouth",<br/>  "ukw": "ukwest"<br/>}</pre> | no |
| <a name="input_short"></a> [short](#input\_short) | Infix: short product code used in resource names. | `string` | `"ldo"` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_alert_rule_ids"></a> [alert\_rule\_ids](#output\_alert\_rule\_ids) | Flat map of every rule created, keyed <kind>/<label>. |
| <a name="output_alert_rule_ids_zipmap"></a> [alert\_rule\_ids\_zipmap](#output\_alert\_rule\_ids\_zipmap) | Flat map of every rule, keyed <kind>/<label>, to { name, id } (feed metadata parent\_id from this). |
<!-- END_TF_DOCS -->
