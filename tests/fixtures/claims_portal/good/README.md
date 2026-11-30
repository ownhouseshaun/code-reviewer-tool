# Claims Portal

Customer-facing insurance claims portal: customers log in, submit claims with supporting documents, track their
status and chat to an AI claims assistant. Staff use the admin console to review claims and export reports.

## Run
    cp .env.example .env        # fill in real values from the secret store; never commit .env
    pip install -r requirements.txt
    APP_ENV=development uvicorn app.main:app --port 8000
    cd web && npm ci && node server.js

## Tests
    pytest

## Layout
- app/       Python API (FastAPI): auth, claims, documents, AI assistant
- web/       Node admin console and customer front end
- seed/      generated sample customers for local development (no real people)
