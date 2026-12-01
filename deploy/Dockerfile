# Copyright (c) 2026 MakeMyTechnology. All rights reserved.
#
# One multi-stage Dockerfile for every NF: build with
#   docker build -f deploy/Dockerfile --build-arg NF=scscf -t mmt-ims/scscf .
# Distroless runtime, static Go binary, offline-friendly (the module
# cache is vendored by `go mod download` against the single dep).
FROM golang:1.21 AS build
ARG NF=pcscf
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/nf ./cmd/${NF}

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/nf /nf
ENTRYPOINT ["/nf"]
