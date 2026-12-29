FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home homeradar \
    && install -d -o homeradar -g homeradar -m 0700 /var/lib/homeradar
WORKDIR /opt/homeradar
COPY backend/ backend/
COPY dist/ dist/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOMENODE_DIR=/var/lib/homeradar HOMENODE_INTERFACE=eth0 HOMENODE_MANAGEMENT_KEY_FILE=/run/secrets/management.key
USER 10001:10001
EXPOSE 8848
HEALTHCHECK --interval=30s --timeout=4s --start-period=15s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8848/api/health',timeout=3).close()"]
ENTRYPOINT ["python", "backend/homeradar.py"]
