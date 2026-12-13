# Experimental image for the verified SRUM plugin path, not the complete OGRE CLI.
FROM python:3.12-slim-trixie@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
COPY runtime/ /usr/local/lib/python3.12/site-packages/
COPY windows/ /opt/forensicbridge/windows/
COPY srum.xml worker.py /opt/forensicbridge/
COPY windows-LICENCE common-LICENCE /opt/forensicbridge/licenses/
ENTRYPOINT ["python", "-I", "/opt/forensicbridge/worker.py"]
