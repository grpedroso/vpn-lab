# Ansible and its helpers in a container, so nothing is installed on the host.
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client qrencode \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir "ansible-core==2.17.*"
