FROM --platform=linux/amd64 docker.io/temporalio/server:1.32.3@sha256:58396de462cc6bba5fc9590412ca1a1e7a112f2a1ae048b1db93b0ca5d8aa3a3
LABEL com.craftedsignal.temporal.patchset="20261221.5" \
      com.temporal.server.version="1.32.2+craftedsignal.5" \
      org.opencontainers.image.version="1.32.2+craftedsignal.5"
USER root
COPY os-security-layer.tar apply-os-layer.sh /tmp/
RUN sh /tmp/apply-os-layer.sh /tmp/os-security-layer.tar && rm /tmp/os-security-layer.tar /tmp/apply-os-layer.sh
USER temporal
COPY --chown=1000:1000 --chmod=0755 temporal-server /usr/local/bin/temporal-server
COPY --chown=1000:1000 sources.json /etc/temporal/patched-sources.json
COPY --chown=1000:1000 os-security.json /etc/temporal/os-security.json
