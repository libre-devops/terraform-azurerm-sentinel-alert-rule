policytest {
  targets = ["sentinel_alert_rule.policy.hcl"]
}

# What the module builds for a scheduled rule when only the required inputs are given.
resource "azurerm_sentinel_alert_rule_scheduled" "module_defaults" {
  attrs = {
    enabled  = true
    incident = []
  }
}

resource "azurerm_sentinel_alert_rule_scheduled" "incidents_asked_for" {
  attrs = {
    enabled  = true
    incident = [{ create_incident_enabled = true }]
  }
}

resource "azurerm_sentinel_alert_rule_scheduled" "disabled" {
  expect_failure = true
  attrs = {
    enabled  = false
    incident = [{ create_incident_enabled = true }]
  }
}

resource "azurerm_sentinel_alert_rule_scheduled" "alerts_only" {
  expect_failure = true
  attrs = {
    enabled  = true
    incident = [{ create_incident_enabled = false }]
  }
}

# What the module builds for a near-real-time rule when only the required inputs are given.
resource "azurerm_sentinel_alert_rule_nrt" "module_defaults" {
  attrs = {
    enabled  = true
    incident = []
  }
}

resource "azurerm_sentinel_alert_rule_nrt" "incidents_asked_for" {
  attrs = {
    enabled  = true
    incident = [{ create_incident_enabled = true }]
  }
}

resource "azurerm_sentinel_alert_rule_nrt" "disabled" {
  expect_failure = true
  attrs = {
    enabled  = false
    incident = [{ create_incident_enabled = true }]
  }
}

resource "azurerm_sentinel_alert_rule_nrt" "alerts_only" {
  expect_failure = true
  attrs = {
    enabled  = true
    incident = [{ create_incident_enabled = false }]
  }
}
