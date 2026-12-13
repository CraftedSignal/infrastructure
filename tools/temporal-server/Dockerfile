FROM --platform=linux/amd64 docker.io/temporalio/server:1.32.2@sha256:7bf69188a6232fea14869b9cef3d94aa82a1601d99517f7e86c71f22da4e0670
LABEL com.craftedsignal.temporal.patchset="20261212.4" \
      com.temporal.server.version="1.32.2+craftedsignal.4" \
      org.opencontainers.image.version="1.32.2+craftedsignal.4"
USER root
COPY os-security-layer.tar apply-os-layer.sh /tmp/
RUN sh /tmp/apply-os-layer.sh /tmp/os-security-layer.tar && rm /tmp/os-security-layer.tar /tmp/apply-os-layer.sh
USER temporal
COPY --chown=1000:1000 --chmod=0755 temporal-server /usr/local/bin/temporal-server
COPY --chown=1000:1000 sources.json /etc/temporal/patched-sources.json
COPY --chown=1000:1000 os-security.json /etc/temporal/os-security.json
