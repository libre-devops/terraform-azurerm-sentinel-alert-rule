output "alert_rule_ids" {
  description = "One flat map of every rule created, keyed <kind>/<label>, to its id."
  value = merge(
    { for k, r in azurerm_sentinel_alert_rule_scheduled.this : "scheduled/${k}" => r.id },
    { for k, r in azurerm_sentinel_alert_rule_nrt.this : "nrt/${k}" => r.id },
    { for k, r in azurerm_sentinel_alert_rule_ms_security_incident.this : "ms_security_incident/${k}" => r.id },
    { for k, r in azurerm_sentinel_alert_rule_fusion.this : "fusion/${k}" => r.id },
    { for k, r in azurerm_sentinel_alert_rule_machine_learning_behavior_analytics.this : "mlba/${k}" => r.id },
    { for k, r in azurerm_sentinel_alert_rule_anomaly_built_in.this : "anomaly_built_in/${k}" => r.id },
    { for k, r in azurerm_sentinel_alert_rule_anomaly_duplicate.this : "anomaly_duplicate/${k}" => r.id },
  )
}

output "alert_rule_ids_zipmap" {
  description = "One flat map of every rule created, keyed <kind>/<label>, to { name, id }, for easy composition (metadata parent_id, for example)."
  value = merge(
    { for k, r in azurerm_sentinel_alert_rule_scheduled.this : "scheduled/${k}" => { name = r.name, id = r.id } },
    { for k, r in azurerm_sentinel_alert_rule_nrt.this : "nrt/${k}" => { name = r.name, id = r.id } },
    { for k, r in azurerm_sentinel_alert_rule_ms_security_incident.this : "ms_security_incident/${k}" => { name = r.name, id = r.id } },
    { for k, r in azurerm_sentinel_alert_rule_fusion.this : "fusion/${k}" => { name = k, id = r.id } },
    { for k, r in azurerm_sentinel_alert_rule_machine_learning_behavior_analytics.this : "mlba/${k}" => { name = r.name, id = r.id } },
    { for k, r in azurerm_sentinel_alert_rule_anomaly_built_in.this : "anomaly_built_in/${k}" => { name = r.name, id = r.id } },
    { for k, r in azurerm_sentinel_alert_rule_anomaly_duplicate.this : "anomaly_duplicate/${k}" => { name = r.name, id = r.id } },
  )
}

output "anomaly_built_in_alert_rules" {
  description = "Map of built-in anomaly rule label to the full rule object."
  value       = azurerm_sentinel_alert_rule_anomaly_built_in.this
}

output "anomaly_duplicate_alert_rules" {
  description = "Map of duplicated anomaly rule label to the full rule object."
  value       = azurerm_sentinel_alert_rule_anomaly_duplicate.this
}

output "fusion_alert_rules" {
  description = "Map of fusion rule label to a curated rule object (the provider's name attribute is deprecated, so the full object is not exported)."
  value = {
    for k, r in azurerm_sentinel_alert_rule_fusion.this : k => {
      id                       = r.id
      alert_rule_template_guid = r.alert_rule_template_guid
      enabled                  = r.enabled
      source                   = r.source
    }
  }
}

output "mlba_alert_rules" {
  description = "Map of machine learning behavior analytics rule name to the full rule object."
  value       = azurerm_sentinel_alert_rule_machine_learning_behavior_analytics.this
}

output "ms_security_incident_alert_rules" {
  description = "Map of Microsoft security incident rule name to the full rule object."
  value       = azurerm_sentinel_alert_rule_ms_security_incident.this
}

output "nrt_alert_rules" {
  description = "Map of NRT rule name to the full rule object."
  value       = azurerm_sentinel_alert_rule_nrt.this
}

output "scheduled_alert_rules" {
  description = "Map of scheduled rule name to the full rule object."
  value       = azurerm_sentinel_alert_rule_scheduled.this
}

output "workspace_id" {
  description = "The Log Analytics workspace id the rules landed in (parsed from an onboarding id when one was given)."
  value       = local.workspace_id
}
