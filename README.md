# Elizeba Go SDK

Manage platform secret metadata and ordered targets using the Secrets API.
Use a caller-owned Resty v3 client with an HTTPS base URL, a timeout, disabled redirects and no retries.
Call `secrets.NewClientFromResty(client, token)` and pass the ETag returned by a read to the next write.
On HTTP 412 reload and review the current configuration. Never include secret values in catalog requests.
Omitted PATCH fields preserve their values. Use explicit JSON null to remove a rotation policy or verifier.

## WorkOS Connect

Configure `ELIZEBA_ENDPOINT` (trusted API base URL), `ELIZEBA_ISSUER`
(trusted AuthKit HTTPS origin without a trailing slash) and `ELIZEBA_CLIENT_ID`.
For local access use the public client and run `elizeba auth login`. Register
`http://127.0.0.1:*/auth/callback` and grant `secrets:catalog:manage:platform`.
The CLI stores refresh credentials in the OS keychain. Run `elizeba auth logout`
to remove them locally. Already issued tokens may remain valid until expiry.

Machine access works locally and in automation. Use a separate M2M client ID
and inject `ELIZEBA_CLIENT_SECRET` from a secret store. Never supply that secret to a browser or public client.

Create a source with `connect.New(connect.Config{Endpoint: endpoint, Issuer: issuer,
ClientID: id, ClientSecret: secret})`, handle the error, and pass the source to
`secrets.NewClientWithTokenSource(client, source)`. Omit the secret for
browser login. Bind the Resty base URL to the same trusted endpoint. Do not follow
redirects, enable HTTP debug logs or print credentials.

Run `go test ./...` with Go 1.26 or newer. Licensed under Apache-2.0.
