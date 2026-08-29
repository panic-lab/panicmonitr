ARG BASE_IMAGE=ubuntu:24.04@sha256:33ceb71981b602c1a7443a53469e4dba065f7503eab3078a2d7a57a2ab987517
FROM ${BASE_IMAGE}

ENV container=docker
ENV DEBIAN_FRONTEND=noninteractive

RUN if command -v apt-get >/dev/null 2>&1; then \
      apt-get update && \
      apt-get install -y --no-install-recommends \
        binutils ca-certificates curl dbus-user-session libpam-systemd passwd procps \
        systemd systemd-sysv util-linux && \
      apt-get clean && rm -rf /var/lib/apt/lists/*; \
    else \
      dnf -y install \
        binutils ca-certificates curl passwd procps-ng shadow-utils systemd util-linux && \
      dnf clean all; \
    fi

WORKDIR /workspace
COPY . /workspace

# Build the actual frozen release artifact inside every distro matrix image.
RUN curl -LsSf https://astral.sh/uv/0.12.7/install.sh | sh && \
    /root/.local/bin/uv python install 3.12 && \
    /root/.local/bin/uv venv --python 3.12 /opt/panic-build && \
    /root/.local/bin/uv pip install --python /opt/panic-build/bin/python . pyinstaller && \
    /opt/panic-build/bin/pyinstaller --clean --noconfirm panic-monitor.spec && \
    install -m755 dist/panic-monitor /usr/local/bin/panic-monitor && \
    /usr/local/bin/panic-monitor --version && \
    /usr/local/bin/panic-monitor --selftest && \
    ! /usr/local/bin/panic-monitor --healthcheck

# Keep systemd in charge of the container and avoid host-device assumptions.
RUN systemctl mask \
      dev-hugepages.mount sys-fs-fuse-connections.mount \
      systemd-remount-fs.service getty.target console-getty.service || true

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
