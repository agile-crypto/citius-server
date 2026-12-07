#!/bin/sh
# Starts the PostgreSQL 18 instance the [PG] tests of this package use
# (make test-postgres). Its defaults match postgresDSN in the tests.

podman machine start

podman volume create citius-test-data-pg18

## DSN: postgres://citius:citius@localhost:5433/citius_test?sslmode=disable
podman run -d \
  --name citius-test-pg18 \
  -e POSTGRES_USER=citius \
  -e POSTGRES_PASSWORD=citius \
  -e POSTGRES_DB=citius_test \
  -p 127.0.0.1:5433:5432 \
  -v citius-test-data-pg18:/var/lib/postgresql \
  --health-cmd 'pg_isready -U citius -d citius_test' \
  --health-interval 2s \
  --health-retries 15 \
  docker.io/library/postgres:18