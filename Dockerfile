# syntax=docker/dockerfile:1
# stdlib only: no pip install, the base image is the only dependency. Pinned by digest: Renovate also
# picks up rebuilds of the same tag (Alpine security fixes), each one an automatic patch release
FROM python:3.15.3-alpine@sha256:f45f653bdb4fe612ace86462b88f185fbcd54d2a000bff80be87fc09e1605732

# stdlib app: pip is unused, and it vendors an old setuptools (pip/_vendor, 70.3.0) that Trivy reports and
# Renovate can't see (it comes with the base image)
RUN pip uninstall -y pip

COPY app/ /app/
COPY site/ /srv/

ENV PYTHONUNBUFFERED=1 PORT=80 WEB_ROOT=/srv
EXPOSE 80
# scan data in, exploited-feed results + Settings + login out (state/hot/)
VOLUME ["/srv/state"]

# 127.0.0.1, not localhost: alpine resolves localhost to ::1 first, the app listens on IPv4
HEALTHCHECK --interval=1m --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO /dev/null http://127.0.0.1/healthz || exit 1

CMD ["python3", "/app/app.py"]
