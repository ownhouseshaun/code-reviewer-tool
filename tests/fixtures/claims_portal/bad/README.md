# Claims Portal

Customer-facing insurance claims portal: customers log in, submit claims with supporting documents, track their
status and chat to an AI claims assistant. Staff use the admin console to review claims and export reports.

## Run
    pip install -r requirements.txt
    uvicorn app.main:app --port 8000
    cd web && npm install && node server.js

## Layout
- app/       Python API (FastAPI): auth, claims, documents, AI assistant
- web/       Node admin console and customer front end
- seed/      sample customers for local development
