FROM docker.io/library/python@sha256:a943ed02f4e22d024d2b4fc5083619497dfb9bc1c64c193861f3bc6d3074f5b1 AS builder
# Offline SQLite verification needs only the Python standard library.
# Remove package installers, bundled wheels, and third-party packages entirely.
RUN python3 -I -c "import pathlib,shutil,sysconfig; p=pathlib.Path(sysconfig.get_path('purelib')); shutil.rmtree(p); p.mkdir(); shutil.rmtree(pathlib.Path(sysconfig.get_path('stdlib'))/'ensurepip',ignore_errors=True)"
FROM scratch
COPY --from=builder / /
LABEL org.opencontainers.image.description="Offline SQLite backup and restore verification utility"
USER 1000:1000
WORKDIR /tmp
ENTRYPOINT ["/usr/local/bin/python3", "-I", "-B"]
