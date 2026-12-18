# One small Ubuntu VM in AWS, reachable on SSH (from you only) and on the two
# VPN ports. Run it through scripts/terraform.sh.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = "vpn-lab" } # makes every lab resource easy to find in the console
  }
}

# The VPC every account gets in every region: one VM needs nothing more.
data "aws_vpc" "default" {
  default = true
}

# x86_64 or arm64, whichever the chosen instance type runs.
data "aws_ec2_instance_type" "vm" {
  instance_type = var.instance_type
}

# Newest official Ubuntu 24.04 image (099720109477 is Canonical).
data "aws_ami" "ubuntu" {
  owners      = ["099720109477"]
  most_recent = true
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-*-server-*"]
  }
  filter {
    name   = "architecture"
    values = data.aws_ec2_instance_type.vm.supported_architectures
  }
}

resource "aws_key_pair" "lab" {
  key_name   = "vpn-lab"
  public_key = file(var.ssh_public_key_path)
}

resource "aws_security_group" "vpn" {
  name        = "vpn-lab"
  description = "SSH from the admin, the two VPN ports from anywhere"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "SSH, only from the admin address"
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = [var.admin_cidr]
  }

  ingress {
    description = "WireGuard"
    protocol    = "udp"
    from_port   = 51820
    to_port     = 51820
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "our VPN"
    protocol    = "udp"
    from_port   = 51821
    to_port     = 51821
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "Path MTU discovery (fragmentation needed)"
    protocol    = "icmp"
    from_port   = 3 # ICMP type
    to_port     = 4 # ICMP code
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    protocol    = "-1"
    from_port   = 0
    to_port     = 0
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "vpn" {
  ami                         = data.aws_ami.ubuntu.id
  instance_type               = var.instance_type
  key_name                    = aws_key_pair.lab.key_name
  vpc_security_group_ids      = [aws_security_group.vpn.id]
  associate_public_ip_address = true

  metadata_options {
    http_tokens = "required" # IMDSv2 only: blocks the classic SSRF path to instance credentials
  }

  tags = { Name = "vpn-lab" }
}
