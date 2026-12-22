# AEGIS

**Advanced Enterprise Guardian for Intrusion Security**

[![CI](https://github.com/xniclaserdx/aegis-public/actions/workflows/ci.yml/badge.svg)](https://github.com/xniclaserdx/aegis-public/actions/workflows/ci.yml)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-blue.svg)](https://www.python.org/downloads/)

AEGIS is a university project that simulates network traffic classification. A Flask dashboard displays predictions from a PyTorch classifier trained on KDD Cup 1999 traffic. It uses historical records and does not monitor a live network.

![AEGIS traffic monitor with generated connections](screenshots/dashboard-demo.png)

## Try the dashboard offline

The offline demo uses generated examples. It runs locally without a login, server, model or dataset. With Python 3.12 installed, clone the source while skipping the optional Git LFS download.

```sh
git -c filter.lfs.smudge= -c filter.lfs.process= -c filter.lfs.required=false clone https://github.com/xniclaserdx/aegis-public.git
cd aegis-public
python -m pip install Jinja2
python dashboard_demo.py
```

Open `build/dashboard.html` in a recent browser. Try **Stop**, **Start**, **Flagged only** and the reset button. Theme changes persist when browser storage is available.

## Run the Flask application

Create a virtual environment and activate it before installing dependencies.

```sh
python -m venv .venv
# Windows PowerShell
.venv\Scripts\Activate.ps1
# macOS or Linux
source .venv/bin/activate
```

```sh
python -m pip install -r requirements.txt
python -c "from shutil import copyfile; copyfile('.env.example', '.env')"
```

Copy the example only for a new installation. Keep your existing `.env` when upgrading. Provide independent random values for `SECRET_KEY` and `PASSWORD_PEPPER`. Generate each with `python -c "import secrets; print(secrets.token_urlsafe(48))"`. Changing the pepper affects password verification for existing accounts.

Configure `MAIL_HOST`, `MAIL_PORT`, `MAIL_USER` and `MAIL_PASSWORD` for an SMTP server supporting STARTTLS. Login verification codes and password reset links require email delivery.

```sh
python app_webserver.py
```

Open [localhost on port 5000](http://localhost:5000/login) for local development with `FORCE_HTTPS=False`. Use HTTPS for deployments and keep CSRF protection enabled. The authenticated dashboard loads the Socket.IO browser client from `cdn.socket.io`.

1. Register an account, sign in and enter the six-digit email code within two minutes.
2. Open **Traffic monitor**. Model resources load on the first **Start** and are shared across sessions. This can take a minute or more and requires several GB of available memory.
3. Totals cover the simulation since its last reset. Charts cover the last 30 events received by this tab. The table shows the latest five matching events. **Received data** lets you search, filter and sort up to 120 connections from your session.
4. **Stop** pauses sampling. **Reset** stops the simulation and clears its history in all tabs sharing the session.
5. The **Model** page shows historical results alongside the current checkpoint's SHA-256 checksum and download link.

## Select the traffic file

The repository tracks `kddcup_data_corrected.csv` with Git LFS. If the object is available from the remote, use `git lfs pull`. If GitHub returns 404 or you already have the file, set `AEGIS_DATASET_PATH` in `.env` to an existing local copy. Windows accepts forward slashes.

```dotenv
AEGIS_DATASET_PATH=C:/data/kddcup_data_corrected.csv
```

The bundled checkpoint expects the original headerless CSV with 41 features and a label. Compare its SHA-256 digest with the object ID shown by `git lfs ls-files --long`. A tiny text pointer contains only metadata. The encoded categories and feature scales depend on the input file.

## Model training and evaluation

Run `python backend_train.py` to score an existing `trained_nn_model.pth` against the full input. These scores describe the input file and are not held-out validation scores.

When the checkpoint is absent, the trainer evaluates five folds with independent scalers and optimizers, then trains the final model on all rows. Use a separate working copy without the checkpoint for a new training run. The offline demo and automated tests leave the checkpoint untouched.

## Accounts and deployment

The admin **Users** page requires an account with the `admin` role. New registrations receive the `user` role. Account changes revoke affected credentials. The app creates `users_datastore.csv` and `log.txt` as needed. Keep these files and `.env` private.

The CSV transaction lock, session store, throttling, simulation rooms and histories are process-local. Run one application process. Restarting it clears sessions and pending verification and reset tokens. This project is intended for demonstration.

## Checks

Run the Python tests from the project directory. They use small fixtures and mocked email delivery.

```sh
python -m unittest discover -p "*test*.py"
```

The optional browser checks use a separate development dependency.

```sh
python -m pip install playwright
python -m playwright install chromium
python browser_checks.py
```

Set `BROWSER_CHANNEL=chrome` or `BROWSER_CHANNEL=msedge` to use an installed browser. GitHub Actions also checks Python and JavaScript syntax and renders authentication pages.

## License

[MIT](LICENSE)
