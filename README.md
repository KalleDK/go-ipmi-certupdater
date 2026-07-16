# go-ipmi-certupdater

`ipmi-certupdater` is a small CLI tool that keeps the TLS certificate on a
Redfish-compatible BMC (Baseboard Management Controller / IPMI) up-to-date.
It is designed to run as a [Lego](https://github.com/go-acme/lego) deploy hook
so that your BMC's web interface is always protected by a valid ACME
certificate.

When invoked, the tool:

1. Reads the new certificate produced by Lego from the file system.
2. Fetches the certificate currently installed on the BMC.
3. Skips the upload if both certificates are identical (idempotent).
4. Uploads the new certificate and private key to the BMC.
5. Triggers a BMC reset so the new certificate takes effect.

## Installation

Pre-built binaries for Linux (amd64/arm64) are available on the
[Releases](../../releases) page as `.zip`, `.tar.gz`, `.apk`, and `.deb`
archives.

To build from source you need Go 1.21 or later:

```sh
go install github.com/KalleDK/go-ipmi-certupdater/cmd/ipmi-certupdater@latest
```

## Configuration

Create a YAML configuration file (default: `config.yml` in the working
directory).  An annotated example is provided in
[`examples/config.yml`](examples/config.yml):

```yaml
# Hostname or IP address of the BMC.
host: ipmi.local

# Redfish credentials.
username: admin
password: secretpassword

# Set to true to skip TLS certificate verification when connecting to the
# BMC. Useful during initial setup when the BMC still has a self-signed
# certificate.
allow_insecure: true
```

A different configuration file can be selected with the `-c / --config` flag:

```sh
ipmi-certupdater --config /etc/ipmi-certupdater/config.yml
```

## Usage as a Lego deploy hook

Lego sets the following environment variables before calling the deploy hook:

| Variable              | Description                                   |
|-----------------------|-----------------------------------------------|
| `LEGO_CERT_PATH`      | Path to the issued PEM certificate file.      |
| `LEGO_CERT_KEY_PATH`  | Path to the corresponding private key file.   |
| `LEGO_CERT_DOMAIN`    | The domain name the certificate was issued for.|

Configure Lego to call `ipmi-certupdater` after each successful renewal:

```sh
lego --email you@example.com \
     --domains ipmi.example.com \
     --http \
     run \
     --run-hook "ipmi-certupdater --config /etc/ipmi-certupdater/config.yml"
```

Or set it as a `renew` hook:

```sh
lego renew --renew-hook "ipmi-certupdater --config /etc/ipmi-certupdater/config.yml"
```

## Flags

| Flag               | Short | Default      | Description                          |
|--------------------|-------|--------------|--------------------------------------|
| `--config`         | `-c`  | `config.yml` | Path to the YAML configuration file. |

## Security considerations

* Store `config.yml` with restrictive permissions (`chmod 600`) because it
  contains the BMC password in plain text.
* Use `allow_insecure: false` (the default) in production so that the
  connection to the BMC is fully verified.

## License

[MIT](LICENSE)
