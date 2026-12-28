ARG BASE=debian:12
FROM --platform=linux/amd64 golang:1.22-alpine AS build
FROM ${BASE} AS base
FROM scratch
COPY --from=build /app /app
COPY --from=ghcr.io/astral-sh/uv:0.4.0 /uv /bin/uv
FROM nginx:1.27@sha256:0000000000000000000000000000000000000000000000000000000000000001
