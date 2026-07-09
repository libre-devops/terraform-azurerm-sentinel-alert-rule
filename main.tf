locals {
  # The workspace id, parsed back out of an onboarding (onboardingStates) id when given one. Taking
  # the sentinel module's onboarding_id makes the onboarding dependency explicit in composition.
  workspace_id = can(regex("(?i)/providers/Microsoft.SecurityInsights/onboardingStates/", var.workspace_id)) ? regex("(?i)^(.*)/providers/Microsoft\\.SecurityInsights/onboardingStates/[^/]*$", var.workspace_id)[0] : var.workspace_id
}

resource "azurerm_sentinel_alert_rule_scheduled" "this" {
  for_each = var.scheduled_alert_rules

  log_analytics_workspace_id = local.workspace_id
  name                       = coalesce(each.value.name, each.key)
  display_name               = coalesce(each.value.display_name, each.key)
  query                      = each.value.query
  severity                   = each.value.severity

  description                 = each.value.description
  enabled                     = each.value.enabled
  alert_rule_template_guid    = each.value.alert_rule_template_guid
  alert_rule_template_version = each.value.alert_rule_template_version
  custom_details              = each.value.custom_details
  query_frequency             = each.value.query_frequency
  query_period                = each.value.query_period
  suppression_duration        = each.value.suppression_duration
  suppression_enabled         = each.value.suppression_enabled
  tactics                     = each.value.tactics
  techniques                  = each.value.techniques
  trigger_operator            = each.value.trigger_operator
  trigger_threshold           = each.value.trigger_threshold

  dynamic "alert_details_override" {
    for_each = each.value.alert_details_override

    content {
      description_format   = alert_details_override.value.description_format
      display_name_format  = alert_details_override.value.display_name_format
      severity_column_name = alert_details_override.value.severity_column_name
      tactics_column_name  = alert_details_override.value.tactics_column_name

      dynamic "dynamic_property" {
        for_each = alert_details_override.value.dynamic_properties

        content {
          name  = dynamic_property.value.name
          value = dynamic_property.value.value
        }
      }
    }
  }

  dynamic "entity_mapping" {
    for_each = each.value.entity_mappings

    content {
      entity_type = entity_mapping.value.entity_type

      dynamic "field_mapping" {
        for_each = entity_mapping.value.field_mappings

        content {
          column_name = field_mapping.value.column_name
          identifier  = field_mapping.value.identifier
        }
      }
    }
  }

  dynamic "sentinel_entity_mapping" {
    for_each = each.value.sentinel_entity_mappings

    content {
      column_name = sentinel_entity_mapping.value.column_name
    }
  }

  dynamic "event_grouping" {
    for_each = each.value.event_grouping != null ? [each.value.event_grouping] : []

    content {
      aggregation_method = event_grouping.value.aggregation_method
    }
  }

  dynamic "incident" {
    for_each = each.value.incident != null ? [each.value.incident] : []

    content {
      create_incident_enabled = incident.value.create_incident_enabled

      # The provider requires exactly one grouping block; an empty one means provider defaults.
      grouping {
        enabled                 = try(incident.value.grouping.enabled, null)
        entity_matching_method  = try(incident.value.grouping.entity_matching_method, null)
        lookback_duration       = try(incident.value.grouping.lookback_duration, null)
        reopen_closed_incidents = try(incident.value.grouping.reopen_closed_incidents, null)
        by_entities             = try(incident.value.grouping.by_entities, null)
        by_alert_details        = try(incident.value.grouping.by_alert_details, null)
        by_custom_details       = try(incident.value.grouping.by_custom_details, null)
      }
    }
  }
}

resource "azurerm_sentinel_alert_rule_nrt" "this" {
  for_each = var.nrt_alert_rules

  log_analytics_workspace_id = local.workspace_id
  name                       = coalesce(each.value.name, each.key)
  display_name               = coalesce(each.value.display_name, each.key)
  query                      = each.value.query
  severity                   = each.value.severity

  description                 = each.value.description
  enabled                     = each.value.enabled
  alert_rule_template_guid    = each.value.alert_rule_template_guid
  alert_rule_template_version = each.value.alert_rule_template_version
  custom_details              = each.value.custom_details
  suppression_duration        = each.value.suppression_duration
  suppression_enabled         = each.value.suppression_enabled
  tactics                     = each.value.tactics
  techniques                  = each.value.techniques

  dynamic "alert_details_override" {
    for_each = each.value.alert_details_override

    content {
      description_format   = alert_details_override.value.description_format
      display_name_format  = alert_details_override.value.display_name_format
      severity_column_name = alert_details_override.value.severity_column_name
      tactics_column_name  = alert_details_override.value.tactics_column_name

      dynamic "dynamic_property" {
        for_each = alert_details_override.value.dynamic_properties

        content {
          name  = dynamic_property.value.name
          value = dynamic_property.value.value
        }
      }
    }
  }

  dynamic "entity_mapping" {
    for_each = each.value.entity_mappings

    content {
      entity_type = entity_mapping.value.entity_type

      dynamic "field_mapping" {
        for_each = entity_mapping.value.field_mappings

        content {
          column_name = field_mapping.value.column_name
          identifier  = field_mapping.value.identifier
        }
      }
    }
  }

  dynamic "sentinel_entity_mapping" {
    for_each = each.value.sentinel_entity_mappings

    content {
      column_name = sentinel_entity_mapping.value.column_name
    }
  }

  event_grouping {
    aggregation_method = each.value.event_grouping.aggregation_method
  }

  dynamic "incident" {
    for_each = each.value.incident != null ? [each.value.incident] : []

    content {
      create_incident_enabled = incident.value.create_incident_enabled

      grouping {
        enabled                 = try(incident.value.grouping.enabled, null)
        entity_matching_method  = try(incident.value.grouping.entity_matching_method, null)
        lookback_duration       = try(incident.value.grouping.lookback_duration, null)
        reopen_closed_incidents = try(incident.value.grouping.reopen_closed_incidents, null)
        by_entities             = try(incident.value.grouping.by_entities, null)
        by_alert_details        = try(incident.value.grouping.by_alert_details, null)
        by_custom_details       = try(incident.value.grouping.by_custom_details, null)
      }
    }
  }
}

resource "azurerm_sentinel_alert_rule_ms_security_incident" "this" {
  for_each = var.ms_security_incident_alert_rules

  log_analytics_workspace_id = local.workspace_id
  name                       = coalesce(each.value.name, each.key)
  display_name               = coalesce(each.value.display_name, each.key)
  product_filter             = each.value.product_filter
  severity_filter            = each.value.severity_filter

  description                 = each.value.description
  enabled                     = each.value.enabled
  alert_rule_template_guid    = each.value.alert_rule_template_guid
  display_name_filter         = each.value.display_name_filter
  display_name_exclude_filter = each.value.display_name_exclude_filter
}

# name is not set: it is deprecated on fusion rules (removed in provider v5; the service fixes the
# name to the template), so the map key is only a plan-side label.
resource "azurerm_sentinel_alert_rule_fusion" "this" {
  for_each = var.fusion_alert_rules

  log_analytics_workspace_id = local.workspace_id
  alert_rule_template_guid   = each.value.alert_rule_template_guid
  enabled                    = each.value.enabled

  dynamic "source" {
    for_each = coalesce(each.value.sources, [])

    content {
      name    = source.value.name
      enabled = source.value.enabled

      dynamic "sub_type" {
        for_each = coalesce(source.value.sub_types, [])

        content {
          name               = sub_type.value.name
          enabled            = sub_type.value.enabled
          severities_allowed = sub_type.value.severities_allowed
        }
      }
    }
  }
}

resource "azurerm_sentinel_alert_rule_machine_learning_behavior_analytics" "this" {
  for_each = var.mlba_alert_rules

  log_analytics_workspace_id = local.workspace_id
  name                       = each.key
  alert_rule_template_guid   = each.value.alert_rule_template_guid
  enabled                    = each.value.enabled
}

resource "azurerm_sentinel_alert_rule_anomaly_built_in" "this" {
  for_each = var.anomaly_built_in_alert_rules

  log_analytics_workspace_id = local.workspace_id
  mode                       = each.value.mode
  enabled                    = each.value.enabled

  name         = each.value.name
  display_name = each.value.display_name
}

resource "azurerm_sentinel_alert_rule_anomaly_duplicate" "this" {
  for_each = var.anomaly_duplicate_alert_rules

  log_analytics_workspace_id = local.workspace_id
  display_name               = coalesce(each.value.display_name, each.key)
  built_in_rule_id           = each.value.built_in_rule_id
  mode                       = each.value.mode
  enabled                    = each.value.enabled

  dynamic "multi_select_observation" {
    for_each = each.value.multi_select_observations

    content {
      name   = multi_select_observation.value.name
      values = multi_select_observation.value.values
    }
  }

  dynamic "single_select_observation" {
    for_each = each.value.single_select_observations

    content {
      name  = single_select_observation.value.name
      value = single_select_observation.value.value
    }
  }

  dynamic "prioritized_exclude_observation" {
    for_each = each.value.prioritized_exclude_observations

    content {
      name       = prioritized_exclude_observation.value.name
      prioritize = prioritized_exclude_observation.value.prioritize
      exclude    = prioritized_exclude_observation.value.exclude
    }
  }

  dynamic "threshold_observation" {
    for_each = each.value.threshold_observations

    content {
      name  = threshold_observation.value.name
      value = threshold_observation.value.value
    }
  }
}
