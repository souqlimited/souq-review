# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build

WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/souqreview ./cmd/souqreview

FROM alpine:3
RUN apk add --no-cache ca-certificates git && adduser -D -u 10001 review
COPY --from=build /out/souqreview /usr/local/bin/souqreview
USER review
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/souqreview"]
