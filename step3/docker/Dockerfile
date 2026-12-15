# Monitoring hub in Docker (hub 2.31.0). Built by hub-install.sh --docker, or by hand:
#   copy the step3 folder into build/, then  docker compose up -d --build  (see compose.yml)
# Runs the same hub as a Proxmox container or VM: Prometheus, Alertmanager, WireGuard and the hub app, with
# hubctl.py standing in for systemd. Settings and data live in Docker volumes; "Update now" works as usual.
FROM debian:12-slim
ARG PROM_VER=3.5.0
ARG AM_VER=0.28.1
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8 HUB_DOCKER=1 TZ=Europe/London
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-venv tzdata wireguard-tools iproute2 iptables curl ca-certificates apache2-utils openssl tar procps openssh-client \
      libpango-1.0-0 libpangoft2-1.0-0 fonts-dejavu-core libharfbuzz-subset0 \
 && rm -rf /var/lib/apt/lists/*
# fixed ids so the files in the volumes always belong to the same users
RUN groupadd --system --gid 990 prometheus && useradd --system --uid 990 --gid 990 --no-create-home --shell /usr/sbin/nologin prometheus \
 && groupadd --system --gid 991 alert-assistant && useradd --system --uid 991 --gid 991 --no-create-home --shell /usr/sbin/nologin alert-assistant
RUN set -e; arch=$(dpkg --print-architecture); cd /tmp; \
    for p in prometheus:$PROM_VER alertmanager:$AM_VER; do n=${p%%:*}; v=${p#*:}; f=$n-$v.linux-$arch.tar.gz; \
      curl -fsSLO https://github.com/prometheus/$n/releases/download/v$v/$f; \
      curl -fsSL https://github.com/prometheus/$n/releases/download/v$v/sha256sums.txt | grep " $f\$" | sha256sum -c -; \
      tar xzf $f; done; \
    install -m 755 prometheus-$PROM_VER.linux-$arch/prometheus prometheus-$PROM_VER.linux-$arch/promtool \
      alertmanager-$AM_VER.linux-$arch/alertmanager alertmanager-$AM_VER.linux-$arch/amtool /usr/local/bin/; \
    ln -s /usr/local/bin/promtool /usr/bin/promtool; rm -rf /tmp/*
COPY step3 /opt/hub-bundle/step3
RUN install -d /opt/hub-docker && cp /opt/hub-bundle/step3/docker/hubctl.py /opt/hub-bundle/step3/docker/entrypoint.sh /opt/hub-docker/ \
 && chmod 755 /opt/hub-docker/* \
 && printf '#!/bin/sh\nexec python3 /opt/hub-docker/hubctl.py systemctl "$@"\n' > /usr/local/bin/systemctl \
 && printf '#!/bin/sh\nexec python3 /opt/hub-docker/hubctl.py journalctl "$@"\n' > /usr/local/bin/journalctl \
 && chmod 755 /usr/local/bin/systemctl /usr/local/bin/journalctl
EXPOSE 8080 8443 9090 51820/udp
ENTRYPOINT ["/opt/hub-docker/entrypoint.sh"]
