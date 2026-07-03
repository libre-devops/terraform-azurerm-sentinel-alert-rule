# Forwarded into the tags module for the DeployedBranch / DeployedRepo tags. The terraform-azure
# action fills these in CI via TF_VAR_deployed_branch / TF_VAR_deployed_repo; empty when run locally.
variable "deployed_branch" {
  description = "Git branch the deployment came from. Auto-filled in CI from TF_VAR_deployed_branch."
  type        = string
  default     = ""
}

variable "deployed_repo" {
  description = "Repository URL the deployment came from. Auto-filled in CI from TF_VAR_deployed_repo."
  type        = string
  default     = ""
}

variable "enable_fusion_rule" {
  description = "Manage the Fusion rule. Off by default: Sentinel pre-enables BuiltInFusion on every new workspace, so a net-new create conflicts (import it instead on real workspaces)."
  type        = bool
  default     = false
}

variable "enable_mlba_rule" {
  description = "Create the MLBA rule. Off by default: MLBA templates only exist in workspaces already fed by the matching connector."
  type        = bool
  default     = false
}

variable "loc" {
  description = "Outfix: short Azure region code used in resource names (for example uks)."
  type        = string
  default     = "uks"
}

variable "mlba_template_guid" {
  description = "The MLBA alert rule template GUID to enable when enable_mlba_rule is true (read it from your workspace's alert rule templates)."
  type        = string
  default     = "fa118b98-de46-4e94-87f9-8e6d5060b60b"
}

variable "regions" {
  description = "Map of short region codes to Azure region slugs."
  type        = map(string)
  default = {
    uks = "uksouth"
    ukw = "ukwest"
    eus = "eastus"
    euw = "westeurope"
  }
}

variable "short" {
  description = "Infix: short product code used in resource names."
  type        = string
  default     = "ldo"
}
