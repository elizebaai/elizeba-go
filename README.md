# Elizeba Go SDK

Manage platform secret metadata and ordered targets using the Secrets API.
Use a caller-owned Resty v3 client with an HTTPS base URL, a timeout, disabled redirects and no retries.
Call `secrets.NewClientFromResty(client, token)` and pass the ETag returned by a read to the next write.
On HTTP 412 reload and review the current configuration. Never include secret values in catalog requests.
Omitted PATCH fields preserve their values. Use explicit JSON null to remove a rotation policy or verifier.

Run `go test ./...` with Go 1.24 or newer. Licensed under Apache-2.0.
