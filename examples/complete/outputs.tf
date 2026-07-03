output "alert_rule_ids" {
  description = "Flat map of every rule created, keyed <kind>/<label>."
  value       = module.sentinel_alert_rule.alert_rule_ids
}

output "alert_rule_ids_zipmap" {
  description = "Flat map of every rule, keyed <kind>/<label>, to { name, id } (feed metadata parent_id from this)."
  value       = module.sentinel_alert_rule.alert_rule_ids_zipmap
}
