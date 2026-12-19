STARTTLS for LDAP: `starttls: ldap` (the StartTLS extended operation).
Examples `ldap-good` (OpenLDAP 2.6 on OpenSSL 3.5, `TLSECName` with the
hybrid group first), `ldap-broken-ecname` (`TLSECName prime256v1`) and
`ldap-broken-noble` (Ubuntu 24.04, OpenSSL 3.0). A server that refuses
StartTLS (OpenLDAP without a certificate) ends the run with an error that
says so.
