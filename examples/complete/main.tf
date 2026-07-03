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
  version = "~> 4.0"

  resource_groups = [{ name = local.rg_name, location = local.location, tags = module.tags.tags }]
}

module "log_analytics" {
  source  = "libre-devops/log-analytics-workspace/azurerm"
  version = "~> 4.0"

  resource_group_id = module.rg.ids[local.rg_name]
  location          = local.location
  tags              = module.tags.tags

  log_analytics_workspaces = { (local.law_name) = {} }
}

module "sentinel" {
  source  = "libre-devops/sentinel/azurerm"
  version = "~> 4.0"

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
