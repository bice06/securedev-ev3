FROM jenkins/jenkins:lts

USER root

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl gnupg docker.io && \
    rm -rf /var/lib/apt/lists/*
