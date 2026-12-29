"""Independent historical layout; production floor activation must not change it."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

HISTORICAL_CONFIGURATION = (b"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ti-bot-config\n"
                            b"  namespace: ti-bot\ndata:\n  config.yaml: |\n    reviewed: true\n")


def historical_pair(destination, repository):
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    record = Path(repository) / "k8s/threat-bot/release-prod.json"
    identity = json.loads(record.read_text())
    source = identity["source"]
    image = identity["image"]["repository"] + "@" + identity["image"]["digest"]
    checksum = hashlib.sha256(HISTORICAL_CONFIGURATION).hexdigest()
    manifest = destination / "historical-deployment.yaml"
    manifest.write_text(f'''apiVersion: apps/v1
kind: Deployment
metadata:
  name: ti-bot
  namespace: ti-bot
  annotations:
    threat-bot.craftedsignal.io/source-repository: "{source['repository']}"
    threat-bot.craftedsignal.io/source-revision: "{source['sha']}"
  labels:
    app.kubernetes.io/name: ti-bot
spec:
  replicas: 1
  strategy:
    type: Recreate
  selector:
    matchLabels:
      app.kubernetes.io/name: ti-bot
  template:
    metadata:
      labels:
        app.kubernetes.io/name: ti-bot
        app.kubernetes.io/version: "{source['sha']}"
      annotations:
        threat-bot.craftedsignal.io/config-sha256: "{checksum}"
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        runAsGroup: 1000
        fsGroup: 1000
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: ti-bot
          # Source: {source['repository']}@{source['sha']}. Digest-pinned release.
          image: {image}
          volumeMounts:
            - name: config
              mountPath: /app/config
              readOnly: true
            - name: data
              mountPath: /app/data
            - name: tmp
              mountPath: /tmp
      nodeSelector:
        example.invalid/pool: historical
      volumes:
        - name: config
          configMap:
            name: ti-bot-config
        - name: data
          persistentVolumeClaim:
            claimName: ti-bot-data
        - name: tmp
          emptyDir: {{}}
''')
    config = destination / "historical-configmap.yaml"
    config.write_bytes(HISTORICAL_CONFIGURATION)
    return SimpleNamespace(manifest=manifest, config=config, record=record)
