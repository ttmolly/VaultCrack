from fastapi import FastAPI, UploadFile, File, Depends, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
import uvicorn
import os

app = FastAPI(title="VaultCrack")

# Mount frontend
app.mount("/static", StaticFiles(directory="../frontend"), name="static")

@app.get("/", response_class=HTMLResponse)
async def root():
    with open("../frontend/index.html") as f:
        return f.read()

@app.get("/api/status")
async def status():
    return {"status": "locked", "message": "Enter password to unlock vault"}

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8080)
