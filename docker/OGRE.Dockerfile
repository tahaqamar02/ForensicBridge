FROM python:3.12-slim-trixie@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
COPY site-packages/ /usr/local/lib/python3.12/site-packages/
COPY configuration/ /opt/forensicbridge/configuration/
COPY worker.py /opt/forensicbridge/worker.py
COPY licences/ /opt/forensicbridge/licenses/
ENTRYPOINT ["python", "-I", "/opt/forensicbridge/worker.py"]
