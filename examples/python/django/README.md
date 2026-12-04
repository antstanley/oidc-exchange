# Django + oidc-exchange

Minimal example integrating oidc-exchange into a Django project using a
catch-all view that delegates to `handle_request_sync`.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Generate a signing key

Run this from this directory. The shared [`../config.toml`](../config.toml) reads the key from
`./keys/signing.pem` and stores its SQLite database in `./data`:

```bash
mkdir -p keys data
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out keys/signing.pem
```

## Run

```bash
python manage.py runserver 8080
```

The OIDC endpoints are available at `http://localhost:8080/auth/`.
