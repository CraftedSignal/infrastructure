FROM docker.io/library/python@sha256:126f2210ebec7ff8255c04c07ffe01d28b3bbce1bad53db9eb07291d26515b42 AS builder
# The official Python base predates these signed Alpine security revisions.
ADD --checksum=sha256:c052b732278c0ddae64ae49c1e1c0c0243a2657402a3dbd2028d6e75f24b1c8b https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/busybox-1.38.0-r13.apk /tmp/busybox-1.38.0-r13.apk
ADD --checksum=sha256:dff14c9e59422138bc9317b8a6eedaf23aae8ed05b82b02a7d3a1dbf12cad7a4 https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/busybox-binsh-1.38.0-r13.apk /tmp/busybox-binsh-1.38.0-r13.apk
ADD --checksum=sha256:5933ae84f4ad0d1e60752ff39a8016e4a649f0e6817f3cb712f82234a7e97b0f https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/ssl_client-1.38.0-r13.apk /tmp/ssl_client-1.38.0-r13.apk
ADD --checksum=sha256:043c7afb6f3397f4d21f11cb5ddcd00de36a9b2d82477c73dee37b46b9bad236 https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/sqlite-libs-3.54.1-r1.apk /tmp/sqlite-libs-3.54.1-r1.apk
RUN apk add --no-network --no-cache --repositories-file /dev/null /tmp/busybox-1.38.0-r13.apk /tmp/busybox-binsh-1.38.0-r13.apk /tmp/ssl_client-1.38.0-r13.apk /tmp/sqlite-libs-3.54.1-r1.apk && rm /tmp/busybox-1.38.0-r13.apk /tmp/busybox-binsh-1.38.0-r13.apk /tmp/ssl_client-1.38.0-r13.apk /tmp/sqlite-libs-3.54.1-r1.apk
# Offline SQLite verification needs only the Python standard library.
# Remove package installers, bundled wheels, and third-party packages entirely.
RUN python3 -I -c "import pathlib,shutil,sysconfig; p=pathlib.Path(sysconfig.get_path('purelib')); shutil.rmtree(p); p.mkdir(); shutil.rmtree(pathlib.Path(sysconfig.get_path('stdlib'))/'ensurepip',ignore_errors=True)"
FROM scratch
COPY --from=builder / /
LABEL org.opencontainers.image.description="Offline SQLite backup and restore verification utility"
USER 1000:1000
WORKDIR /tmp
ENTRYPOINT ["/usr/local/bin/python3", "-I", "-B"]
