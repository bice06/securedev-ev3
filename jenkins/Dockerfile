FROM jenkins/jenkins:lts

USER root

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl gnupg docker-cli && \
    rm -rf /var/lib/apt/lists/*
