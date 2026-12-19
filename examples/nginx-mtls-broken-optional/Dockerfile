# nginx from Ubuntu 26.04, which links the system OpenSSL 3.5.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends nginx-light openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /etc/nginx/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/nginx/tls/key.pem -out /etc/nginx/tls/cert.pem \
      -subj /CN=nginx-example -days 3650 \
 && chmod 0444 /etc/nginx/tls/key.pem
COPY nginx.conf /etc/nginx/pqassay.conf
USER nobody
EXPOSE 8443
ENTRYPOINT ["nginx", "-c", "/etc/nginx/pqassay.conf"]
