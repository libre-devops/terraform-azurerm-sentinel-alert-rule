# Analytics rules that run and that analysts get to see. In an HCP Terraform or Terraform Enterprise policy set,
# these check every azurerm_sentinel_alert_rule_scheduled and azurerm_sentinel_alert_rule_nrt in a plan, whichever
# module or resource block they come from. The other kinds of alert rule are not checked.
policy {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 5.0.0, < 6.0.0"
    }
  }
}

resource_policy "azurerm_sentinel_alert_rule_scheduled" "scheduled_rule_enabled" {
  enforcement_level = "advisory"

  enforce {
    condition     = attrs.enabled == true
    error_message = "Set enabled to true, so that the rule runs. A disabled rule is there in the list but detects nothing. Ignore this while the rule is switched off on purpose, for example to tune it."
  }
}

resource_policy "azurerm_sentinel_alert_rule_scheduled" "scheduled_rule_creates_incidents" {
  enforcement_level = "advisory"

  locals {
    # Without an incident block Azure creates incidents, so no block passes.
    creates_incidents = core::alltrue([for incident in attrs.incident : incident.create_incident_enabled == true])
  }

  enforce {
    condition     = local.creates_incidents
    error_message = "Set create_incident_enabled to true in the incident block, so that the alerts reach the incident queue. The Defender portal does not show the alerts of a rule that creates no incidents. Ignore this if the rule only collects information for later analysis."
  }
}

resource_policy "azurerm_sentinel_alert_rule_nrt" "nrt_rule_enabled" {
  enforcement_level = "advisory"

  enforce {
    condition     = attrs.enabled == true
    error_message = "Set enabled to true, so that the rule runs. A disabled rule is there in the list but detects nothing. Ignore this while the rule is switched off on purpose, for example to tune it."
  }
}

resource_policy "azurerm_sentinel_alert_rule_nrt" "nrt_rule_creates_incidents" {
  enforcement_level = "advisory"

  locals {
    # Without an incident block Azure creates incidents, so no block passes.
    creates_incidents = core::alltrue([for incident in attrs.incident : incident.create_incident_enabled == true])
  }

  enforce {
    condition     = local.creates_incidents
    error_message = "Set create_incident_enabled to true in the incident block, so that the alerts reach the incident queue. The Defender portal does not show the alerts of a rule that creates no incidents. Ignore this if the rule only collects information for later analysis."
  }
}
