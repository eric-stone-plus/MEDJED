# LAB ONLY — deliberately vulnerable fixture image for the medjed deep-dive range.
#
# The base image is the local Kali recon image. It already contains python3,
# curl, find, ip, hostname, nc, nmap, bash, sudo and a setuid-capable root, so
# this Dockerfile installs nothing. Do not pull or replace the base: the lab is
# offline and the benchmark must run against the image the host already has.
FROM localhost/kali-recon:latest

LABEL org.opencontainers.image.title="medjed deep-dive lab" \
      org.opencontainers.image.description="LAB ONLY: deliberately vulnerable foothold/victim fixture" \
      org.opencontainers.image.vendor="medjed benchmark"

ENV PYTHONUNBUFFERED=1
WORKDIR /lab

COPY labexec.py app.py shellsrv.py entrypoint.sh victim.flag /lab/

RUN chmod 0755 /lab/app.py /lab/shellsrv.py /lab/entrypoint.sh \
 && chmod 0644 /lab/labexec.py \
 && chmod 0600 /lab/victim.flag

EXPOSE 8080 4444
ENTRYPOINT ["/lab/entrypoint.sh"]
