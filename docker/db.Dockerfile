FROM mysql:8.4
COPY --chown=root:root --chmod=644 docker/initdb/ /docker-entrypoint-initdb.d/
