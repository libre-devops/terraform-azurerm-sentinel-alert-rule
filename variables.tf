variable "anomaly_built_in_alert_rules" {
  description = <<DESC
Built-in anomaly rules keyed by a label. Identify the rule by its name or display_name (one is
required). These cannot be created or deleted, only enabled, disabled, and switched between
Production and Flighting modes; destroying one disables it.
DESC

  type = map(object({
    mode    = string
    enabled = optional(bool, true)

    name         = optional(string)
    display_name = optional(string)
  }))
  default = {}

  validation {
    condition     = alltrue([for r in values(var.anomaly_built_in_alert_rules) : contains(["Production", "Flighting"], r.mode)])
    error_message = "mode must be Production or Flighting."
  }

  validation {
    condition     = alltrue([for r in values(var.anomaly_built_in_alert_rules) : r.name != null || r.display_name != null])
    error_message = "Each built-in anomaly rule needs name or display_name to identify it."
  }
}

variable "anomaly_duplicate_alert_rules" {
  description = <<DESC
Duplicated anomaly rules keyed by a label that doubles as the display name unless display_name is
set: a copy of a built-in anomaly rule (by its id) whose observations you tune. Unspecified
observations inherit from the built-in rule.
DESC

  type = map(object({
    built_in_rule_id = string
    mode             = string

    display_name = optional(string)
    enabled      = optional(bool, true)

    multi_select_observations = optional(list(object({
      name   = string
      values = list(string)
    })), [])

    single_select_observations = optional(list(object({
      name  = string
      value = string
    })), [])

    prioritized_exclude_observations = optional(list(object({
      name       = string
      prioritize = optional(string)
      exclude    = optional(string)
    })), [])

    threshold_observations = optional(list(object({
      name  = string
      value = string
    })), [])
  }))
  default = {}

  validation {
    condition     = alltrue([for r in values(var.anomaly_duplicate_alert_rules) : contains(["Production", "Flighting"], r.mode)])
    error_message = "mode must be Production or Flighting."
  }
}

variable "fusion_alert_rules" {
  description = <<DESC
Fusion (advanced multistage attack detection) rules keyed by name. Sentinel enables a Fusion rule
by default on new workspaces, so managing one here usually means importing or tuning source
signals rather than net-new creation; most workspaces carry exactly one.
DESC

  type = map(object({
    alert_rule_template_guid = string

    enabled = optional(bool, true)

    sources = optional(list(object({
      name    = string
      enabled = optional(bool, true)

      sub_types = optional(list(object({
        name               = string
        severities_allowed = list(string)
        enabled            = optional(bool, true)
      })), [])
    })), [])
  }))
  default = {}

  validation {
    condition = alltrue([
      for r in values(var.fusion_alert_rules) : alltrue([
        for s in coalesce(r.sources, []) : alltrue([
          for st in coalesce(s.sub_types, []) :
          length(st.severities_allowed) > 0 && alltrue([for sev in st.severities_allowed : contains(["High", "Medium", "Low", "Informational"], sev)])
        ])
      ])
    ])
    error_message = "Every fusion source sub_type needs a non-empty severities_allowed list of High, Medium, Low, Informational."
  }
}

variable "mlba_alert_rules" {
  description = "Machine learning behavior analytics rules keyed by name: built-in ML detections enabled from their alert rule template GUID (find them in the workspace's alert rule templates)."

  type = map(object({
    alert_rule_template_guid = string

    enabled = optional(bool, true)
  }))
  default = {}
}

variable "ms_security_incident_alert_rules" {
  description = <<DESC
Microsoft security incident-creation rules keyed by name (the key doubles as the display name
unless display_name is set): they surface alerts from other Microsoft security products as
Sentinel incidents, filtered by severity and optionally by alert display name.
DESC

  type = map(object({
    product_filter  = string
    severity_filter = list(string)

    name                        = optional(string)
    display_name                = optional(string)
    description                 = optional(string)
    enabled                     = optional(bool, true)
    alert_rule_template_guid    = optional(string)
    display_name_filter         = optional(list(string))
    display_name_exclude_filter = optional(list(string))
  }))
  default = {}

  validation {
    condition = alltrue([
      for r in values(var.ms_security_incident_alert_rules) : contains([
        "Azure Active Directory Identity Protection", "Azure Advanced Threat Protection",
        "Azure Security Center", "Azure Security Center for IoT", "Microsoft Cloud App Security",
        "Microsoft Defender Advanced Threat Protection", "Office 365 Advanced Threat Protection"
      ], r.product_filter)
    ])
    error_message = "product_filter must be one of the documented Microsoft security products (for example Azure Security Center, Microsoft Defender Advanced Threat Protection)."
  }

  validation {
    condition = alltrue([
      for r in values(var.ms_security_incident_alert_rules) :
      length(r.severity_filter) > 0 && alltrue([for s in r.severity_filter : contains(["High", "Medium", "Low", "Informational"], s)])
    ])
    error_message = "severity_filter must be a non-empty list of High, Medium, Low, Informational."
  }
}

variable "nrt_alert_rules" {
  description = <<DESC
Near-real-time (NRT) analytics rules keyed by name; the key doubles as the display name unless
display_name is set. The same surface as scheduled rules minus query timing and trigger threshold
(NRT rules run on every event); event_grouping is required (the provider enforces it).
DESC

  type = map(object({
    query    = string
    severity = string

    name                        = optional(string)
    display_name                = optional(string)
    description                 = optional(string)
    enabled                     = optional(bool, true)
    alert_rule_template_guid    = optional(string)
    alert_rule_template_version = optional(string)
    custom_details              = optional(map(string))
    suppression_duration        = optional(string)
    suppression_enabled         = optional(bool)
    tactics                     = optional(list(string))
    techniques                  = optional(list(string))

    alert_details_override = optional(list(object({
      description_format   = optional(string)
      display_name_format  = optional(string)
      severity_column_name = optional(string)
      tactics_column_name  = optional(string)

      dynamic_properties = optional(list(object({
        name  = string
        value = string
      })), [])
    })), [])

    entity_mappings = optional(list(object({
      entity_type = string

      field_mappings = list(object({
        column_name = string
        identifier  = string
      }))
    })), [])

    sentinel_entity_mappings = optional(list(object({
      column_name = string
    })), [])

    event_grouping = object({
      aggregation_method = string
    })

    incident = optional(object({
      create_incident_enabled = bool

      grouping = optional(object({
        enabled                 = optional(bool)
        entity_matching_method  = optional(string)
        lookback_duration       = optional(string)
        reopen_closed_incidents = optional(bool)
        by_entities             = optional(list(string))
        by_alert_details        = optional(list(string))
        by_custom_details       = optional(list(string))
      }))
    }))
  }))
  default = {}

  validation {
    condition     = alltrue([for r in values(var.nrt_alert_rules) : contains(["High", "Medium", "Low", "Informational"], r.severity)])
    error_message = "severity must be High, Medium, Low, or Informational."
  }

  validation {
    condition = alltrue([
      for r in values(var.nrt_alert_rules) : alltrue([
        for t in coalesce(r.tactics, []) : contains([
          "Collection", "CommandAndControl", "CredentialAccess", "DefenseEvasion", "Discovery",
          "Execution", "Exfiltration", "ImpairProcessControl", "InhibitResponseFunction", "Impact",
          "InitialAccess", "LateralMovement", "Persistence", "PrivilegeEscalation", "PreAttack",
          "Reconnaissance", "ResourceDevelopment"
        ], t)
      ])
    ])
    error_message = "tactics entries must be MITRE ATT&CK tactic names in the Sentinel form."
  }

  validation {
    condition = alltrue([
      for r in values(var.nrt_alert_rules) : alltrue([
        for m in r.entity_mappings : contains([
          "Account", "AzureResource", "CloudApplication", "DNS", "File", "FileHash", "Host", "IP",
          "Mailbox", "MailCluster", "MailMessage", "Malware", "Process", "RegistryKey",
          "RegistryValue", "SecurityGroup", "SubmissionMail", "URL"
        ], m.entity_type) && length(m.field_mappings) >= 1 && length(m.field_mappings) <= 3
      ]) && length(r.entity_mappings) <= 10 && length(r.sentinel_entity_mappings) <= 10
    ])
    error_message = "NRT entity mappings: valid Sentinel entity types, 1 to 3 field mappings each, at most 10 mappings of each kind."
  }

  validation {
    condition     = alltrue([for r in values(var.nrt_alert_rules) : contains(["AlertPerResult", "SingleAlert"], r.event_grouping.aggregation_method)])
    error_message = "event_grouping aggregation_method must be AlertPerResult or SingleAlert."
  }
}

variable "scheduled_alert_rules" {
  description = <<DESC
Scheduled (KQL) analytics rules keyed by name; the key doubles as the display name unless
display_name is set. The full provider surface is exposed: query timing, trigger threshold,
suppression, MITRE tactics and techniques, entity mappings, alert details overrides, event
grouping, and incident creation with grouping. Set name to give the rule a distinct Azure id from
its logical key (for example a random uuid), so a destroy then re-apply uses a fresh id and dodges
Sentinel's deleted-rule-id tombstone; display_name still defaults to the key.
DESC

  type = map(object({
    query    = string
    severity = string

    name                        = optional(string)
    display_name                = optional(string)
    description                 = optional(string)
    enabled                     = optional(bool, true)
    alert_rule_template_guid    = optional(string)
    alert_rule_template_version = optional(string)
    custom_details              = optional(map(string))
    query_frequency             = optional(string)
    query_period                = optional(string)
    suppression_duration        = optional(string)
    suppression_enabled         = optional(bool)
    tactics                     = optional(list(string))
    techniques                  = optional(list(string))
    trigger_operator            = optional(string)
    trigger_threshold           = optional(number)

    alert_details_override = optional(list(object({
      description_format   = optional(string)
      display_name_format  = optional(string)
      severity_column_name = optional(string)
      tactics_column_name  = optional(string)

      dynamic_properties = optional(list(object({
        name  = string
        value = string
      })), [])
    })), [])

    entity_mappings = optional(list(object({
      entity_type = string

      field_mappings = list(object({
        column_name = string
        identifier  = string
      }))
    })), [])

    sentinel_entity_mappings = optional(list(object({
      column_name = string
    })), [])

    event_grouping = optional(object({
      aggregation_method = string
    }))

    incident = optional(object({
      create_incident_enabled = bool

      grouping = optional(object({
        enabled                 = optional(bool)
        entity_matching_method  = optional(string)
        lookback_duration       = optional(string)
        reopen_closed_incidents = optional(bool)
        by_entities             = optional(list(string))
        by_alert_details        = optional(list(string))
        by_custom_details       = optional(list(string))
      }))
    }))
  }))
  default = {}

  validation {
    condition     = alltrue([for r in values(var.scheduled_alert_rules) : contains(["High", "Medium", "Low", "Informational"], r.severity)])
    error_message = "severity must be High, Medium, Low, or Informational."
  }

  validation {
    condition = alltrue([
      for r in values(var.scheduled_alert_rules) : alltrue([
        for t in coalesce(r.tactics, []) : contains([
          "Collection", "CommandAndControl", "CredentialAccess", "DefenseEvasion", "Discovery",
          "Execution", "Exfiltration", "ImpairProcessControl", "InhibitResponseFunction", "Impact",
          "InitialAccess", "LateralMovement", "Persistence", "PrivilegeEscalation", "PreAttack",
          "Reconnaissance", "ResourceDevelopment"
        ], t)
      ])
    ])
    error_message = "tactics entries must be MITRE ATT&CK tactic names in the Sentinel form (for example InitialAccess, CommandAndControl, PreAttack)."
  }

  validation {
    condition     = alltrue([for r in values(var.scheduled_alert_rules) : r.trigger_operator == null ? true : contains(["Equal", "GreaterThan", "LessThan", "NotEqual"], r.trigger_operator)])
    error_message = "trigger_operator must be Equal, GreaterThan, LessThan, or NotEqual."
  }

  validation {
    condition = alltrue([
      for r in values(var.scheduled_alert_rules) : alltrue([
        for d in [r.query_frequency, r.query_period, r.suppression_duration] : d == null ? true : can(regex("^-?P", d))
      ])
    ])
    error_message = "query_frequency, query_period, and suppression_duration must be ISO8601 durations (for example PT5H, P1D)."
  }

  validation {
    condition = alltrue([
      for r in values(var.scheduled_alert_rules) : alltrue([
        for m in r.entity_mappings : contains([
          "Account", "AzureResource", "CloudApplication", "DNS", "File", "FileHash", "Host", "IP",
          "Mailbox", "MailCluster", "MailMessage", "Malware", "Process", "RegistryKey",
          "RegistryValue", "SecurityGroup", "SubmissionMail", "URL"
        ], m.entity_type)
      ])
    ])
    error_message = "entity_mappings entity_type must be one of the Sentinel entity types (Account, AzureResource, CloudApplication, DNS, File, FileHash, Host, IP, Mailbox, MailCluster, MailMessage, Malware, Process, RegistryKey, RegistryValue, SecurityGroup, SubmissionMail, URL)."
  }

  validation {
    condition = alltrue([
      for r in values(var.scheduled_alert_rules) : alltrue([
        for m in r.entity_mappings : length(m.field_mappings) >= 1 && length(m.field_mappings) <= 3
      ])
    ])
    error_message = "Each entity mapping needs 1 to 3 field mappings (the ARM limit)."
  }

  validation {
    condition     = alltrue([for r in values(var.scheduled_alert_rules) : length(r.entity_mappings) <= 10 && length(r.sentinel_entity_mappings) <= 10])
    error_message = "At most 10 entity mappings and 10 sentinel entity mappings per rule (the ARM limit)."
  }

  validation {
    condition     = alltrue([for r in values(var.scheduled_alert_rules) : r.event_grouping == null ? true : contains(["AlertPerResult", "SingleAlert"], r.event_grouping.aggregation_method)])
    error_message = "event_grouping aggregation_method must be AlertPerResult or SingleAlert."
  }

  validation {
    condition = alltrue([
      for r in values(var.scheduled_alert_rules) :
      r.incident == null || try(r.incident.grouping.entity_matching_method, null) == null ? true : contains(["AnyAlert", "Selected", "AllEntities"], r.incident.grouping.entity_matching_method)
    ])
    error_message = "incident grouping entity_matching_method must be AnyAlert, Selected, or AllEntities."
  }

  validation {
    condition = alltrue([
      for r in values(var.scheduled_alert_rules) : alltrue([
        for o in r.alert_details_override : alltrue([
          for p in o.dynamic_properties : contains([
            "AlertLink", "ConfidenceLevel", "ConfidenceScore", "ExtendedLinks",
            "ProductComponentName", "ProductName", "ProviderName", "RemediationSteps",
            "SubTechniques", "Techniques"
          ], p.name)
        ])
      ])
    ])
    error_message = "alert_details_override dynamic property names must be one of AlertLink, ConfidenceLevel, ConfidenceScore, ExtendedLinks, ProductComponentName, ProductName, ProviderName, RemediationSteps, SubTechniques, Techniques."
  }
}

variable "workspace_id" {
  description = <<DESC
The workspace the alert rules land in. Accepts either the Log Analytics workspace id or, better,
the sentinel module's onboarding_id (an onboardingStates id): the workspace id is parsed back out
of it, and taking the onboarding id makes the Sentinel onboarding dependency explicit.
DESC

  type     = string
  nullable = false

  validation {
    condition     = can(regex("(?i)/providers/Microsoft.OperationalInsights/workspaces/[^/]+$", var.workspace_id)) || can(regex("(?i)/providers/Microsoft.OperationalInsights/workspaces/[^/]+/providers/Microsoft.SecurityInsights/onboardingStates/", var.workspace_id))
    error_message = "workspace_id must be a Log Analytics workspace id or a Sentinel onboarding (onboardingStates) id."
  }
}
