output "public_ip" {
  description = "changes if the VM is stopped and started again"
  value       = aws_instance.vpn.public_ip
}

output "ssh" {
  value = "ssh -i secrets/ssh/vpn-lab ubuntu@${aws_instance.vpn.public_ip}"
}
