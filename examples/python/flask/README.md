# Flask + oidc-exchange

Minimal example mounting oidc-exchange as a WSGI sub-application under `/auth`
using Werkzeug's `DispatcherMiddleware`.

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
python app.py
```

The OIDC endpoints are available at `http://localhost:5000/auth/`.
