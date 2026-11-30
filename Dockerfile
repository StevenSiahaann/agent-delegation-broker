# ==============================================================================
# Multi-Stage Distroless Go Container (Rule 08: Non-Root, < 25MB Final Image)
# ==============================================================================
FROM golang:1.27-alpine AS builder

WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/broker ./cmd/broker

FROM gcr.io/distroless/static-debian12:nonroot AS runtime

USER nonroot:nonroot
WORKDIR /app
COPY --from=builder /out/broker /app/broker

EXPOSE 8080
ENTRYPOINT ["/app/broker"]

