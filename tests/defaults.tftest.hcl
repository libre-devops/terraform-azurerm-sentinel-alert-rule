# Tests for the module. azurerm is mocked (no credentials, no cloud):
#   terraform init -backend=false && terraform test

mock_provider "azurerm" {}

variables {
  workspace_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-ldo-uks-tst-001/providers/Microsoft.OperationalInsights/workspaces/log-ldo-uks-tst-001"
}

# A scheduled rule exercising the full surface: timing, trigger, suppression, tactics, entity
# mappings, alert details override, event grouping, and incident creation with grouping.
run "full_scheduled_rule" {
  command = apply

  variables {
    scheduled_alert_rules = {
      "brute-force-signin" = {
        query    = "SigninLogs | where ResultType == 50126 | summarize count() by UserPrincipalName, IPAddress, bin(TimeGenerated, 5m) | where count_ > 20"
        severity = "High"

        description          = "More than 20 failed sign-ins from one IP inside five minutes."
        query_frequency      = "PT30M"
        query_period         = "PT1H"
        trigger_operator     = "GreaterThan"
        trigger_threshold    = 0
        suppression_enabled  = true
        suppression_duration = "PT2H"
        tactics              = ["CredentialAccess", "InitialAccess"]
        techniques           = ["T1110"]
        custom_details       = { attempts = "count_" }

        alert_details_override = [
          {
            display_name_format = "Brute force against {{UserPrincipalName}}"
            dynamic_properties  = [{ name = "AlertLink", value = "link_column" }]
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

        sentinel_entity_mappings = [{ column_name = "IPAddress" }]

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
  }

  assert {
    condition     = azurerm_sentinel_alert_rule_scheduled.this["brute-force-signin"].display_name == "brute-force-signin"
    error_message = "display_name should default to the map key."
  }

  assert {
    condition     = azurerm_sentinel_alert_rule_scheduled.this["brute-force-signin"].incident[0].grouping[0].entity_matching_method == "Selected"
    error_message = "Incident grouping should pass through."
  }

  assert {
    condition     = length(azurerm_sentinel_alert_rule_scheduled.this["brute-force-signin"].entity_mapping) == 2
    error_message = "Both entity mappings should be created."
  }
}

# An NRT rule with the shared surface, plus the other five kinds in one call.
run "all_other_kinds" {
  command = apply

  variables {
    nrt_alert_rules = {
      "admin-group-change" = {
        query    = "AuditLogs | where OperationName == \"Add member to role\""
        severity = "Medium"

        entity_mappings = [
          {
            entity_type    = "Account"
            field_mappings = [{ column_name = "TargetUserPrincipalName", identifier = "FullName" }]
          },
        ]

        event_grouping = { aggregation_method = "SingleAlert" }
        incident       = { create_incident_enabled = true }
      }
    }

    ms_security_incident_alert_rules = {
      "defender-cloud-high" = {
        product_filter  = "Azure Security Center"
        severity_filter = ["High", "Medium"]
        description     = "Surface Defender for Cloud alerts as incidents."
      }
    }

    fusion_alert_rules = {
      "builtin-fusion" = {
        alert_rule_template_guid = "f71aba3d-28fb-450b-b192-4e76a83015c8"

        sources = [
          {
            name = "Anomalies"
          },
          {
            name = "Alert providers"
            sub_types = [
              { name = "Azure Active Directory Identity Protection", severities_allowed = ["High", "Medium", "Low", "Informational"] },
            ]
          },
        ]
      }
    }

    mlba_alert_rules = {
      "anomalous-ssh" = {
        alert_rule_template_guid = "fa118b98-de46-4e94-87f9-8e6d5060b60b"
      }
    }

    anomaly_built_in_alert_rules = {
      "unusual-signin" = {
        display_name = "Anomalous sign-in location"
        mode         = "Production"
      }
    }

    anomaly_duplicate_alert_rules = {
      "tuned-unusual-signin" = {
        built_in_rule_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-ldo-uks-tst-001/providers/Microsoft.OperationalInsights/workspaces/log-ldo-uks-tst-001/providers/Microsoft.SecurityInsights/securityMLAnalyticsSettings/00000000-0000-0000-0000-00000000cafe"
        mode             = "Flighting"

        threshold_observations    = [{ name = "Anomaly score threshold", value = "0.8" }]
        multi_select_observations = [{ name = "Device types", values = ["Managed", "Unmanaged"] }]
      }
    }
  }

  assert {
    condition     = azurerm_sentinel_alert_rule_nrt.this["admin-group-change"].display_name == "admin-group-change"
    error_message = "NRT display_name should default to the map key."
  }

  assert {
    condition     = azurerm_sentinel_alert_rule_ms_security_incident.this["defender-cloud-high"].product_filter == "Azure Security Center"
    error_message = "product_filter should pass through."
  }

  assert {
    condition     = length(azurerm_sentinel_alert_rule_fusion.this["builtin-fusion"].source) == 2
    error_message = "Both fusion sources should be created."
  }

  assert {
    condition     = azurerm_sentinel_alert_rule_anomaly_duplicate.this["tuned-unusual-signin"].display_name == "tuned-unusual-signin"
    error_message = "Anomaly duplicate display_name should default to the map key."
  }

  assert {
    condition     = output.alert_rule_ids_zipmap["mlba/anomalous-ssh"].name == "anomalous-ssh"
    error_message = "The flat zipmap should carry kind-prefixed keys."
  }

  assert {
    condition     = length(output.alert_rule_ids) == 6
    error_message = "All six rules should land in the flat id map."
  }
}

# Suppression enabled without a duration trips the consistency check.
run "flags_half_configured_suppression" {
  command = apply

  variables {
    scheduled_alert_rules = {
      "sloppy-rule" = {
        query               = "Heartbeat | take 1"
        severity            = "Low"
        suppression_enabled = true
      }
    }
  }

  expect_failures = [check.suppression_configured_consistently]
}

# Grouping configured under create_incident_enabled = false trips the dead-config check.
run "flags_dead_grouping" {
  command = apply

  variables {
    nrt_alert_rules = {
      "dead-grouping" = {
        query    = "Heartbeat | take 1"
        severity = "Low"

        event_grouping = { aggregation_method = "SingleAlert" }

        incident = {
          create_incident_enabled = false
          grouping                = { entity_matching_method = "AllEntities" }
        }
      }
    }
  }

  expect_failures = [check.grouping_only_with_incidents]
}

# A bad severity is rejected.
run "rejects_bad_severity" {
  command = plan

  variables {
    scheduled_alert_rules = {
      bad = { query = "Heartbeat", severity = "Critical" }
    }
  }

  expect_failures = [var.scheduled_alert_rules]
}

# A bad tactic is rejected.
run "rejects_bad_tactic" {
  command = plan

  variables {
    scheduled_alert_rules = {
      bad = { query = "Heartbeat", severity = "High", tactics = ["ZeroDayMagic"] }
    }
  }

  expect_failures = [var.scheduled_alert_rules]
}

# Too many field mappings on an entity mapping are rejected.
run "rejects_too_many_field_mappings" {
  command = plan

  variables {
    scheduled_alert_rules = {
      bad = {
        query    = "Heartbeat"
        severity = "High"

        entity_mappings = [
          {
            entity_type = "Account"
            field_mappings = [
              { column_name = "a", identifier = "Name" },
              { column_name = "b", identifier = "UPNSuffix" },
              { column_name = "c", identifier = "NTDomain" },
              { column_name = "d", identifier = "DnsDomain" },
            ]
          },
        ]
      }
    }
  }

  expect_failures = [var.scheduled_alert_rules]
}

# A bad product filter is rejected.
run "rejects_bad_product_filter" {
  command = plan

  variables {
    ms_security_incident_alert_rules = {
      bad = { product_filter = "Windows Defender", severity_filter = ["High"] }
    }
  }

  expect_failures = [var.ms_security_incident_alert_rules]
}

# An anomaly built-in rule without name or display_name is rejected.
run "rejects_unidentified_anomaly_rule" {
  command = plan

  variables {
    anomaly_built_in_alert_rules = {
      bad = { mode = "Production" }
    }
  }

  expect_failures = [var.anomaly_built_in_alert_rules]
}

# A bad anomaly mode is rejected.
run "rejects_bad_anomaly_mode" {
  command = plan

  variables {
    anomaly_built_in_alert_rules = {
      bad = { mode = "Testing", display_name = "x" }
    }
  }

  expect_failures = [var.anomaly_built_in_alert_rules]
}

# A workspace_id that is neither shape is rejected.
run "rejects_wrong_workspace_id" {
  command = plan

  variables {
    workspace_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-x/providers/Microsoft.KeyVault/vaults/kv-x"
  }

  expect_failures = [var.workspace_id]
}

# The name override lets a rule take a distinct Azure id from its logical key, so a destroy/re-apply
# can use a fresh id and dodge Sentinel's deleted-rule-id tombstone. display_name still defaults to
# the key.
run "name_override" {
  command = plan

  variables {
    scheduled_alert_rules = {
      "brute-force-signin" = {
        name     = "11111111-2222-3333-4444-555555555555"
        query    = "SigninLogs | take 1"
        severity = "High"
      }
    }
  }

  assert {
    condition     = azurerm_sentinel_alert_rule_scheduled.this["brute-force-signin"].name == "11111111-2222-3333-4444-555555555555"
    error_message = "name should use the override when set."
  }

  assert {
    condition     = azurerm_sentinel_alert_rule_scheduled.this["brute-force-signin"].display_name == "brute-force-signin"
    error_message = "display_name should still default to the key."
  }
}
