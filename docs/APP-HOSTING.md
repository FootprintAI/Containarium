# App Hosting Guide

Containarium provides a simple way to deploy and host web applications. Apps are deployed to user containers and are accessible via HTTPS subdomains.

## Connecting

The `containarium app` commands work against a daemon over its REST API, with
`--http` and a token:

```bash
export CONTAINARIUM_TOKEN=<token for the user, or an admin>
containarium app list --http --server <url> --user <username>
```

- `<url>` is the daemon's REST endpoint, for example `https://<server>`, or
  `http://localhost:8080` on the daemon's host. A token is not sent to a remote
  `http://` server.
- The token must be the user's own or an admin's. `--token` and the token saved
  by `containarium login` work too. To issue one on the daemon's host:
  `containarium token generate --username <username> --secret-file /etc/containarium/jwt.secret --raw`.
- Set `CONTAINARIUM_HTTP=true` to leave out `--http`.

Without `--http` the commands connect over gRPC with a client certificate. A
certificate carries no user and no role, so the daemon refuses every call that
acts for a user with `not authorized for this tenant`, whatever the
certificate's name is (and `app list` without `--user` shows nothing).

## Quick Start

### 1. Deploy an Application

```bash
# Deploy from current directory
containarium app deploy myapp --source . --http --server <url> --user <username>

# Deploy with custom port
containarium app deploy myapp --source ./app --port 8080 --http --server <url> --user <username>

# Deploy with environment variables
containarium app deploy myapp --source . \
  --env "DATABASE_URL=postgres://..." \
  --env "API_KEY=secret" \
  --http --server <url> --user <username>
```

### 2. View Your Apps

```bash
# List all apps
containarium app list --http --server <url> --user <username>

# Get detailed info
containarium app get myapp --http --server <url> --user <username>
```

### 3. Manage Your App

```bash
# View logs
containarium app logs myapp --http --server <url> --user <username>

# Stop/start/restart
containarium app stop myapp --http --server <url> --user <username>
containarium app start myapp --http --server <url> --user <username>
containarium app restart myapp --http --server <url> --user <username>

# Delete
containarium app delete myapp --http --server <url> --user <username>
```

## How It Works

### Deployment Flow

1. **Package**: Your source code is packaged into a tarball (excluding `node_modules`, `.git`, etc.)
2. **Upload**: The tarball is uploaded to your container (see [Upload Size Limit](#upload-size-limit))
3. **Detect**: If no Dockerfile is provided, the language is auto-detected
4. **Build**: A Docker image is built inside your container
5. **Run**: The Docker container is started with your app
6. **Route**: A reverse proxy route is configured for HTTPS access

### Architecture

```
Internet
    │
    ▼
┌─────────────────────────────────────────────┐
│             Caddy Reverse Proxy             │
│  (HTTPS termination, auto TLS via Let's    │
│   Encrypt)                                  │
└─────────────────────────────────────────────┘
    │
    │  myapp.containarium.dev → 10.0.3.x:3000
    │
    ▼
┌─────────────────────────────────────────────┐
│            User Container (LXC)             │
│  ┌───────────────────────────────────────┐  │
│  │     Docker Container (your app)       │  │
│  │     - Built from your source          │  │
│  │     - Running on port 3000            │  │
│  └───────────────────────────────────────┘  │
└─────────────────────────────────────────────┘
```

## Upload Size Limit

A deploy request can be at most 4 MiB (4,194,304 bytes). The limit applies to
the compressed tarball plus the other fields of the request, such as
environment variables. `containarium app deploy` prints the tarball size as
`Package size`, so keep that a little under 4096 KB.

Over the REST API, `source_tarball` is base64 inside the JSON body. The limit
applies to the decoded tarball, not to the longer base64 text.

The CLI leaves these out of the tarball:

- Files and directories whose name starts with a dot
- Directories named `node_modules`, `__pycache__`, `vendor` or `target`

Everything else under `--source` counts, including build output, media and
datasets. The CLI does not read `.dockerignore`, so listing a file there does
not make the upload smaller.

## Providing a Dockerfile

For full control over your build, provide a `Dockerfile` in your project root:

```dockerfile
FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production
COPY . .
EXPOSE 3000
CMD ["npm", "start"]
```

If you provide a Dockerfile, Containarium will use it as-is without auto-detection.

## Auto-Detection (Buildpacks)

If no Dockerfile is present, Containarium automatically detects your language and generates an appropriate Dockerfile. See [BUILDPACKS.md](BUILDPACKS.md) for details.

**Supported Languages:**
- Node.js (package.json)
- Python (requirements.txt, Pipfile, pyproject.toml)
- Go (go.mod)
- Rust (Cargo.toml)
- Ruby (Gemfile)
- PHP (composer.json)
- Static sites (index.html)

## Environment Variables

Pass environment variables during deployment:

```bash
containarium app deploy myapp --source . \
  --env "NODE_ENV=production" \
  --env "DATABASE_URL=postgres://user:pass@host:5432/db" \
  --env "SECRET_KEY=your-secret-key" \
  --http --server <url> --user <username>
```

Environment variables are securely passed to your Docker container at runtime.

## Custom Subdomains

By default, your app is accessible at `<username>-<appname>.containarium.dev`. You can customize this:

```bash
containarium app deploy myapp --source . \
  --subdomain my-custom-app \
  --http --server <url> --user <username>
```

Your app will be accessible at `my-custom-app.containarium.dev`.

Rules for the subdomain of a **new** app (the default `<username>-<appname>`
included):

- It must be one DNS label: lowercase letters, digits and inner hyphens, at
  most 63 characters. Dots are refused, so a value such as `shop.example.org`
  can no longer name a host outside the platform's base domain.
- A few labels are reserved for the platform: `www`, `api`, `admin`,
  `console`, `auth`, `app`, `caddy`, `sentinel`, `grafana`, `vm`.
- A label another app already holds is refused (case is ignored). The error
  does not say who holds it.

The subdomain is fixed when the app is first deployed. A redeploy keeps it:
leave `--subdomain` out, or pass the same value; a different value is refused.
To move an app to another subdomain, delete the app and deploy it again.

The image build of a deploy has a deadline of 60 minutes. A build that does not
finish in time is stopped in your box, together with every process it started,
and fails the deploy; the app can then be deleted or deployed again. If the box
does not confirm the stop within one more minute, the deploy fails all the same
and its error says that the build may still be running.

A client that disconnects does not stop a build. The CLI stops waiting after 10
minutes; the deploy goes on without it, and `containarium app get` shows how it
ended (`RUNNING` or `FAILED`).

A delete of an app while a deploy or another delete of the same app is still
running is refused with the retry error "another operation on this app (a
deploy or a delete) is in progress; retry when it has finished"; run it again
once that operation has finished.

Apps deployed before these rules existed keep their subdomain and keep
redeploying under it, even if it would not pass the rules today (for example a
label ending in a hyphen, longer than 63 characters, reserved, or dotted). A
legacy app stored as `<label>.<base-domain>` may be redeployed with
`--subdomain <label>`, since that names the same host.

Grandfathering keeps such values as they are, including ones that already
collide or reach other routes; none of them can be created any more. Known
limits: a stored value equal to the base domain, or ending in the base-domain
string without a dot before it, keeps working and on delete can remove the
base-domain route or another app's route; two legacy apps naming one host in
different forms (`<label>` and `<label>.<base-domain>`, or different case) both
keep routing it. Operators can list such rows in the daemon's Postgres with
the two queries below. Replace `example.com` with the base domain, typed in
lowercase, and in the second query keep a backslash before each dot of it. The
first query also lists every ordinary legacy `<label>.<base-domain>` row, so
its output is a list to read, not a list of faults.

```sql
-- Dotted, mixed-case, base-domain or dot-less-suffix values
SELECT username, name, subdomain FROM apps
WHERE subdomain LIKE '%.%' OR subdomain <> lower(subdomain)
   OR lower(subdomain) = 'example.com'
   OR (lower(subdomain) LIKE '%example.com' AND lower(subdomain) NOT LIKE '%.example.com');

-- Rows naming the same host in different forms
SELECT regexp_replace(lower(subdomain), '\.example\.com$', '') AS host,
       array_agg(username || '/' || name) AS apps
FROM apps GROUP BY 1 HAVING count(*) > 1;
```

## Ports

The default port is 3000. Specify a different port with `--port`:

```bash
containarium app deploy myapp --source . --port 8080 --http --server <url> --user <username>
```

Your app must listen on this port inside the container.

## Logs

View application logs:

```bash
# Last 100 lines (default)
containarium app logs myapp --http --server <url> --user <username>

# Last 500 lines
containarium app logs myapp --tail 500 --http --server <url> --user <username>
```

## App States

| State | Description |
|-------|-------------|
| UPLOADING | Source code is being uploaded |
| BUILDING | Docker image is being built |
| RUNNING | App is running and healthy |
| STOPPED | App was stopped by user |
| FAILED | Build or runtime failure |
| RESTARTING | App is being restarted |

## Troubleshooting

### Build Failed

Check the build logs:
```bash
containarium app logs myapp --http --server <url> --user <username>
```

Common causes:
- Missing dependencies in package.json/requirements.txt
- Syntax errors in Dockerfile
- Network issues during package installation

### Deploy Refused: Message Larger Than Max

```
code = ResourceExhausted desc = grpc: received message larger than max (6292690 vs. 4194304)
```

The request is over the [upload size limit](#upload-size-limit). The first
number is the size of your request in bytes. Move large files out of the
`--source` directory, or point `--source` at a smaller one, then deploy again.
If the app needs those files, download them in the Dockerfile or when the app
starts.

### App Not Accessible

1. Check app state: `containarium app get myapp --http --server <url> --user <username>`
2. Verify port matches your app's listening port
3. Check logs for startup errors

### App Crashes on Startup

1. Check logs for error messages
2. Verify all required environment variables are set
3. Ensure your app handles the PORT environment variable

## Best Practices

1. **Use .dockerignore**: Exclude unnecessary files from the build context
2. **Pin dependencies**: Lock your package versions for reproducible builds
3. **Health checks**: Implement a `/health` endpoint for monitoring
4. **Environment config**: Use environment variables for configuration
5. **Logging**: Write logs to stdout/stderr for easy access

## API Access

Apps can also be managed via the REST API:

```bash
# Deploy
curl -X POST https://<server>/v1/apps \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"username": "alice", "app_name": "myapp", ...}'

# List
curl https://<server>/v1/apps \
  -H "Authorization: Bearer <token>"

# Get
curl https://<server>/v1/apps/alice/myapp \
  -H "Authorization: Bearer <token>"

# Stop
curl -X POST https://<server>/v1/apps/alice/myapp/stop \
  -H "Authorization: Bearer <token>"

# Delete
curl -X DELETE https://<server>/v1/apps/alice/myapp \
  -H "Authorization: Bearer <token>"
```

See the Swagger UI at `/swagger-ui/` for full API documentation.
