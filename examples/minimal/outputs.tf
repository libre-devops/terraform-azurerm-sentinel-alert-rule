output "alert_rule_ids" {
  description = "Flat map of every rule created, keyed <kind>/<label>."
  value       = module.sentinel_alert_rule.alert_rule_ids
}
