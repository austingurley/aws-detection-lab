variable "region" {
  description = "Region for all resources."
  type        = string
  default     = "us-east-2"
}

variable "aws_profile" {
  description = "AWS CLI profile. Leave null to use ambient credentials."
  type        = string
  default     = null
}

variable "alert_email" {
  description = "Address that receives security alerts."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be a valid email address."
  }
}

variable "cloudtrail_log_group_name" {
  description = "CloudTrail log group created by aws-security-foundation."
  type        = string
  default     = "/soc-lab/cloudtrail"
}
