#!/bin/sh
# Starts slapd as the openldap user on a read-only root file system: the
# database lives in /tmp, the container's only writable directory. Port
# 3389, since 389 needs privileges the container does not have.
set -eu
mkdir -p /tmp/slapd/data
exec slapd -f /etc/pqassay/slapd.conf -h ldap://0.0.0.0:3389/ -d stats
