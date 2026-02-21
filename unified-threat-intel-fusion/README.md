# Unified Threat Intelligence & SIEM Fusion

A production-ready platform for correlating threat intelligence with SIEM alerts.

## Architecture
- **Backend**: Python (FastAPI)
- **Frontend**: TypeScript (React + Vite)
- **Database**: (Planned) PostgreSQL / Redis
- **AI**: LLM-based Threat Analysis

## Prerequisites
- Python 3.10+
- Node.js 18+

## Setup & Running

### Backend
1. Navigate to `backend/`:
   ```bash
   cd backend
   ```
2. Create and activate virtual environment (optional but recommended):
   ```bash
   python -m venv venv
   .\venv\Scripts\activate
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Run the server:
   ```bash
   python -m uvicorn app.main:app --reload
   ```

### Frontend
1. Navigate to `frontend/`:
   ```bash
   cd frontend
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Start development server:
   ```bash
   npm run dev
   ```

## Testing
- **Backend**: `python -m pytest`
- **Frontend**: `npm run lint`
