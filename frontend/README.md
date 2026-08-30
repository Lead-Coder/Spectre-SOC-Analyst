# Spectre SOC Frontend

Streamlit dashboard for the FastAPI incident-investigation backend.

## Run

1. Start the backend from `backend`:
   ```powershell
   uvicorn app.main:app --reload --port 8000
   ```
2. Create and activate a virtual environment, then install the frontend dependencies:
   ```powershell
   cd frontend
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. Optionally copy `.env.example` to `.env` and change the API URL.
4. Launch the dashboard:
   ```powershell
   streamlit run app.py
   ```

The UI defaults to `http://localhost:8000/api/v1`. Ingestion results only persist while the current backend process is running because the existing backend uses an in-memory incident store.
