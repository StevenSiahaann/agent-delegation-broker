package httpserver

import (
	"encoding/json"
	"net/http"
)

// BuildOpenAPI31Spec generates the contract-first OpenAPI 3.1.0 specification (Rule 12).
func BuildOpenAPI31Spec(version string) map[string]any {
	if version == "" {
		version = "1.0.0"
	}
	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "Enterprise SSO & Agent Delegation Broker API",
			"version":     version,
			"description": "OIDC/SAML 2.0 Identity Bridge issuing 5-minute strictly scoped Ed25519 JWTs (RFC 8693/9068/9449) with 3-layer Fail-Closed automatic revocation (RFC 7662, OIDC BCL, OpenID SSF/CAEP 1.0).",
		},
		"servers": []map[string]any{
			{"url": "/", "description": "Current Broker Origin"},
		},
		"paths": map[string]any{
			"/t/{tenant}/.well-known/openid-configuration": map[string]any{
				"get": map[string]any{
					"operationId": "getTenantOpenIdConfiguration",
					"summary":     "Per-tenant OAuth/OIDC Authorization Server metadata (RFC 8414)",
					"tags":        []string{"Discovery"},
					"responses":   map[string]any{"200": map[string]any{"description": "Discovery metadata JSON"}},
				},
			},
			"/t/{tenant}/.well-known/jwks.json": map[string]any{
				"get": map[string]any{
					"operationId": "getTenantJwks",
					"summary":     "Per-tenant Ed25519 JSON Web Key Set (RFC 7517)",
					"tags":        []string{"Discovery"},
					"responses":   map[string]any{"200": map[string]any{"description": "Active and grace-period Ed25519 JWKS"}},
				},
			},
			"/t/{tenant}/oauth/token": map[string]any{
				"post": map[string]any{
					"operationId": "exchangeDelegationToken",
					"summary":     "RFC 8693 Token Exchange issuing <=300s scoped Ed25519 JWT (with private_key_jwt & optional DPoP)",
					"tags":        []string{"Delegation"},
					"responses": map[string]any{
						"200": map[string]any{"description": "Issued 5-minute scoped JWT"},
						"401": map[string]any{"$ref": "#/components/responses/ProblemUnauthorized"},
						"403": map[string]any{"$ref": "#/components/responses/ProblemForbidden"},
						"422": map[string]any{"$ref": "#/components/responses/ProblemUnprocessable"},
						"429": map[string]any{"$ref": "#/components/responses/ProblemRateLimited"},
					},
				},
			},
			"/t/{tenant}/oauth/introspect": map[string]any{
				"post": map[string]any{
					"operationId": "introspectDelegationToken",
					"summary":     "Authenticated RFC 7662 Fail-Closed live revocation introspection (audience-bound)",
					"tags":        []string{"Revocation"},
					"responses": map[string]any{
						"200": map[string]any{"description": "Introspection status (active true/false)"},
						"401": map[string]any{"$ref": "#/components/responses/ProblemUnauthorized"},
						"503": map[string]any{"$ref": "#/components/responses/ProblemServiceUnavailable"},
					},
				},
			},
			"/t/{tenant}/ssf/events": map[string]any{
				"post": map[string]any{
					"operationId": "ingestSsfCaepEvent",
					"summary":     "OpenID SSF 1.0 / CAEP 1.0 Security Event Token receiver (RFC 8417)",
					"tags":        []string{"Revocation"},
					"responses": map[string]any{
						"202": map[string]any{"description": "Security Event Token accepted and revocation triggered"},
						"401": map[string]any{"$ref": "#/components/responses/ProblemUnauthorized"},
					},
				},
			},
			"/t/{tenant}/webhooks/scim": map[string]any{
				"post": map[string]any{
					"operationId": "ingestSignedScimWebhook",
					"summary":     "HMAC-SHA256 verified SCIM user offboarding webhook (5-minute replay guard)",
					"tags":        []string{"Revocation"},
					"responses": map[string]any{
						"202": map[string]any{"description": "Webhook accepted"},
						"401": map[string]any{"$ref": "#/components/responses/ProblemUnauthorized"},
					},
				},
			},
			"/api/v1/tenants/{tenant}/delegations": map[string]any{
				"post": map[string]any{
					"operationId": "createDelegationGrant",
					"summary":     "Create a scoped human-to-agent delegation grant",
					"tags":        []string{"Management"},
					"parameters":  []map[string]any{{"$ref": "#/components/parameters/IdempotencyKeyHeader"}},
					"responses": map[string]any{
						"201": map[string]any{"description": "Delegation grant created"},
						"409": map[string]any{"$ref": "#/components/responses/ProblemConflict"},
						"422": map[string]any{"$ref": "#/components/responses/ProblemUnprocessable"},
					},
				},
			},
			"/api/v1/tenants/{tenant}/revocations/kill-switch": map[string]any{
				"post": map[string]any{
					"operationId": "triggerTenantKillSwitch",
					"summary":     "Emergency tenant-wide kill-switch incrementing tenant_revocation_epoch",
					"tags":        []string{"Revocation"},
					"parameters":  []map[string]any{{"$ref": "#/components/parameters/IdempotencyKeyHeader"}},
					"responses": map[string]any{
						"200": map[string]any{"description": "Tenant revocation epoch incremented"},
					},
				},
			},
			"/api/v1/tenants/{tenant}/audit-logs": map[string]any{
				"get": map[string]any{
					"operationId": "listAuditLogs",
					"summary":     "Cursor-paginated immutable audit log timeline",
					"tags":        []string{"Audit"},
					"responses":   map[string]any{"200": map[string]any{"description": "Paginated audit log entries"}},
				},
			},
		},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"BearerAuth": map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
			},
			"parameters": map[string]any{
				"IdempotencyKeyHeader": map[string]any{
					"name":     "Idempotency-Key",
					"in":       "header",
					"required": true,
					"schema":   map[string]any{"type": "string", "format": "uuid"},
				},
			},
			"schemas": map[string]any{
				"ProblemDetails": map[string]any{
					"type":     "object",
					"required": []string{"type", "title", "status", "detail", "code", "trace_id", "timestamp"},
					"properties": map[string]any{
						"type":      map[string]any{"type": "string", "format": "uri"},
						"title":     map[string]any{"type": "string"},
						"status":    map[string]any{"type": "integer"},
						"detail":    map[string]any{"type": "string"},
						"code":      map[string]any{"type": "string"},
						"trace_id":  map[string]any{"type": "string"},
						"timestamp": map[string]any{"type": "string", "format": "date-time"},
					},
				},
			},
			"responses": map[string]any{
				"ProblemUnauthorized":       problemRef("Unauthorized (401)"),
				"ProblemForbidden":          problemRef("Forbidden (403)"),
				"ProblemConflict":           problemRef("Conflict (409)"),
				"ProblemUnprocessable":      problemRef("Unprocessable Entity (422)"),
				"ProblemRateLimited":        problemRef("Too Many Requests (429)"),
				"ProblemServiceUnavailable": problemRef("Service Unavailable (503)"),
			},
		},
	}
}

func problemRef(desc string) map[string]any {
	return map[string]any{
		"description": desc,
		"content": map[string]any{
			"application/problem+json": map[string]any{
				"schema": map[string]any{"$ref": "#/components/schemas/ProblemDetails"},
			},
		},
	}
}

func serveOpenAPIJSON(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(BuildOpenAPI31Spec("1.0.0"))
}

func serveSwaggerUIHTML(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Agent Delegation Broker — OpenAPI 3.1 Docs</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css" />
</head>
<body style="margin:0; background:#0B0F19;">
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js" crossorigin></script>
  <script>
    window.onload = () => {
      window.ui = SwaggerUIBundle({ url: '/api/openapi.json', dom_id: '#swagger-ui', deepLinking: true });
    };
  </script>
</body>
</html>`))
}

