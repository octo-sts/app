variable "project_id" {
  description = "The project ID where all resources created will reside."
}

variable "name" {
  description = "Name indicator, prefixed to resources created."
  default     = "octo-sts"
}

variable "regions" {
  description = "A map from region names to a network and subnetwork.  A service will be created in each region configured to egress the specified traffic via the specified subnetwork."
  type = map(object({
    network = string
    subnet  = string
  }))
}

variable "deletion_protection" {
  type        = bool
  description = "Whether to enable delete protection for the service."
  default     = true
}

variable "private-services" {
  description = "The names of the private services this module depends on."
  type = object({
    eventing-ingress = object({
      name = string
    })
  })
}

variable "domain" {
  description = "The domain that this instance serves on."
  type        = string
}

variable "images" {
  description = "The Octo STS application image."
  type = object({
    app     = optional(string, "chainguard/octo-sts:latest")
    webhook = optional(string, "chainguard/octo-sts-webhook:latest")
  })
  default = {
    app     = "chainguard/octo-sts:latest"
    webhook = "chainguard/octo-sts-webhook:latest"
  }
}

variable "github_apps" {
  description = "The GitHub Apps, each with an app_id, key_version for KMS signing, org_name for multi-org routing, and an optional app_name referenced by trust policy app/app_pattern selectors."
  type = list(object({
    app_id      = number
    key_version = number
    org_name    = optional(string, "")
    app_name    = optional(string, "")
  }))

  validation {
    # parseint mirrors the strconv.ParseInt check in appconfig.Validate;
    # tonumber would diverge (it also accepts floats like "1.5").
    condition     = alltrue([for app in var.github_apps : app.app_name == "" || !can(parseint(app.app_name, 10))])
    error_message = "app_name must not be numeric: numeric trust policy app selectors are reserved for app IDs."
  }

  validation {
    condition     = length([for app in var.github_apps : app.app_name if app.app_name != ""]) == length(distinct([for app in var.github_apps : app.app_name if app.app_name != ""]))
    error_message = "app_name values must be unique across all apps."
  }

  validation {
    condition     = !anytrue([for app in var.github_apps : app.app_name != ""]) || alltrue([for app in var.github_apps : app.org_name != ""])
    error_message = "app_name is only served through the YAML config, which renders in multi-org mode: set org_name on every app (use \"*\" for a single fallback pool). In flat mode, trust policies can still pin by numeric app ID."
  }
}

variable "notification_channels" {
  description = "List of notification channels to alert."
  type        = list(string)
}

variable "github_webhook_organization_filter" {
  description = "The organizations to filter webhook events on (comma separated)."
  type        = string
  default     = ""
}

variable "policy_dir" {
  description = "Directory, relative to the repository root, holding trust policies (OCTOSTS_POLICY_DIR). Set on both the exchange service and the webhook. Deployments that share GitHub orgs should each use their own, so each reads and validates only its own policies."
  type        = string
  default     = ".github/chainguard"
}

variable "sticky_store" {
  description = "Backend for sticky routing (checks:write). Empty string disables."
  type        = string
  default     = ""
}

variable "sticky_store_firestore_collection" {
  description = "Firestore collection for sticky route mappings."
  type        = string
  default     = "sticky-routes"
}

variable "sticky_store_firestore_ttl" {
  description = "TTL for sticky route documents. Reads refresh the TTL, so it only reaps idle mappings; size it above the longest exchange cadence of any checks:write consumer (a bot exchanging daily needs well over 24h) or identities re-roll between exchanges."
  type        = string
  default     = "720h"
}

variable "oidc_block_private_ips" {
  description = "Refuse OIDC discovery and key fetches to private (RFC 1918, fc00::/7) and shared (100.64.0.0/10) addresses (OCTOSTS_OIDC_BLOCK_PRIVATE_IPS). The service egresses private ranges through the VPC, so enable this unless a trusted issuer lives on a private address."
  type        = bool
  default     = false
}

variable "require_app_pin" {
  description = "Reject the exchange for a trust policy that sets neither app nor app_pattern (OCTOSTS_REQUIRE_APP_PIN), in every pool."
  type        = bool
  default     = false
}

variable "policy_cache_size" {
  description = "Number of trust policies cached in memory per exchange process (OCTOSTS_POLICY_CACHE_SIZE). A deployment serving more distinct policies than this evicts and re-reads. Set only on the exchange service; the webhook does not read policies."
  type        = number
  default     = 200

  validation {
    condition     = var.policy_cache_size == floor(var.policy_cache_size) && var.policy_cache_size > 0
    error_message = "policy_cache_size must be a positive integer."
  }
}

variable "org_policy_only" {
  description = "Reject the exchange for a scope that would read a per-repository trust policy, that is any repository other than ORG_POLICY_REPO (OCTOSTS_ORG_POLICY_ONLY)."
  type        = bool
  default     = false
}

variable "org_policy_only_overrides" {
  description = "Override org_policy_only for configured org pools. Unlisted pools inherit the global setting."
  type        = map(bool)
  default     = {}
  nullable    = false

  validation {
    condition = (
      length(distinct([for org in keys(var.org_policy_only_overrides) : lower(org)])) == length(var.org_policy_only_overrides) &&
      length(setsubtract([for org in keys(var.org_policy_only_overrides) : lower(org)], [for app in var.github_apps : lower(app.org_name) if app.org_name != ""])) == 0 &&
      alltrue([for enabled in values(var.org_policy_only_overrides) : enabled != null])
    )
    error_message = "Each override must uniquely match a configured org pool (ignoring case), with a true or false value."
  }
}
