# BROKEN: OpenLDAP 2.6 slapd from Ubuntu 24.04, whose system OpenSSL 3.0 has
# no post-quantum key exchange, as the TLS server under test (StartTLS).
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends slapd openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /etc/pqassay \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/pqassay/key.pem -out /etc/pqassay/cert.pem \
      -subj /CN=ldap-example -days 3650 \
 && chown openldap /etc/pqassay/key.pem \
 && chmod 0600 /etc/pqassay/key.pem
COPY slapd.conf start.sh /etc/pqassay/
USER openldap
EXPOSE 3389
ENTRYPOINT ["sh", "/etc/pqassay/start.sh"]
