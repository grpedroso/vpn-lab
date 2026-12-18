# Set admin_cidr in terraform.tfvars (git-ignored); see terraform.tfvars.example.

variable "region" {
  type    = string
  default = "us-east-2" # Ohio: the AWS project allows only this region
}

variable "admin_cidr" {
  description = "the only address allowed to SSH in, e.g. 203.0.113.7/32"
  type        = string
  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && var.admin_cidr != "0.0.0.0/0"
    error_message = "Use your own public IP as a /32, not the whole internet."
  }
}

variable "instance_type" {
  description = "t3.micro (x86) or t4g.micro (ARM); both are covered by the free plan credits"
  type        = string
  default     = "t3.micro"
}

variable "ssh_public_key_path" {
  type    = string
  default = "../../secrets/ssh/vpn-lab.pub"
}
