# check blocks run after every plan and apply and warn (without blocking) on configuration that would
# quietly misbehave.

# Suppression without a duration set (or vice versa) usually means a half-configured intent: the
# provider defaults fill the gap silently (PT5H), which may not be what was meant.
check "suppression_configured_consistently" {
  assert {
    condition = alltrue(concat(
      [for r in values(var.scheduled_alert_rules) : !(coalesce(r.suppression_enabled, false) && r.suppression_duration == null)],
      [for r in values(var.nrt_alert_rules) : !(coalesce(r.suppression_enabled, false) && r.suppression_duration == null)]
    ))
    error_message = "One or more rules enable suppression without a suppression_duration; the provider silently defaults it to PT5H."
  }
}

# An incident grouping configuration under create_incident_enabled = false does nothing: the rule
# will not create incidents, so the grouping is dead configuration.
check "grouping_only_with_incidents" {
  assert {
    condition = alltrue(concat(
      [for r in values(var.scheduled_alert_rules) : r.incident == null ? true : (r.incident.create_incident_enabled || r.incident.grouping == null)],
      [for r in values(var.nrt_alert_rules) : r.incident == null ? true : (r.incident.create_incident_enabled || r.incident.grouping == null)]
    ))
    error_message = "One or more rules configure incident grouping while create_incident_enabled is false; the grouping is dead configuration."
  }
}
