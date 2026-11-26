FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/ntm
COPY NTM-Library /tmp/ntm-library
COPY NTM-Mesh-Server/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && pip install --no-cache-dir /tmp/ntm-library && rm -rf /tmp/ntm-library
COPY NTM-Mesh-Server/app ./app
COPY release-artifacts ./release-artifacts
RUN useradd --system --uid 10001 --create-home ntm && mkdir -p /srv/ntm/data && chown -R ntm:ntm /srv/ntm
USER ntm
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8000"]
