"""
Paykub Crypto Checkout + HMAC-SHA256 Webhook Example (Python / FastAPI)
Docs:
  - https://paykub.org/docs/python-sdk
  - https://paykub.org/docs/webhooks-hmac-sha256

Install:
  pip install fastapi uvicorn httpx pydantic

Run:
  export PAYKUB_API_KEY="pk_live_your_api_key"
  export PAYKUB_IPN_SECRET="whsec_your_ipn_secret"
  uvicorn main:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from typing import Set

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

PAYKUB_API_BASE = os.getenv("PAYKUB_API_BASE", "https://paykub.org")
PAYKUB_API_KEY = os.getenv("PAYKUB_API_KEY", "")
PAYKUB_IPN_SECRET = os.getenv("PAYKUB_IPN_SECRET", "")
MAX_DRIFT_SECONDS = 300

app = FastAPI(title="Paykub FastAPI Checkout Starter")

# Replace with a UNIQUE database column in production
PROCESSED_INVOICE_IDS: Set[str] = set()


class CheckoutRequest(BaseModel):
    order_id: str = Field(..., min_length=1, max_length=64)
    fiat_amount: float = Field(..., gt=0)
    fiat_currency: str = Field(default="USD", min_length=3, max_length=6)
    preferred_network: str = Field(default="solana")
    preferred_asset: str = Field(default="USDC")


def verify_paykub_signature(raw_body: bytes, signature_header: str, secret: str) -> bool:
    if not signature_header or not secret:
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


@app.post("/checkout")
async def create_checkout(req: CheckoutRequest):
    if not PAYKUB_API_KEY:
        raise HTTPException(status_code=500, detail="PAYKUB_API_KEY is not configured")

    payload = {
        "order_id": req.order_id,
        "fiat_amount": req.fiat_amount,
        "fiat_currency": req.fiat_currency,
        "preferred_network": req.preferred_network,
        "preferred_asset": req.preferred_asset,
    }

    async with httpx.AsyncClient(timeout=15.0) as client:
        response = await client.post(
            f"{PAYKUB_API_BASE}/api/v1/invoices",
            headers={
                "x-api-key": PAYKUB_API_KEY,
                "Content-Type": "application/json",
            },
            json=payload,
        )

    if response.status_code >= 400:
        raise HTTPException(status_code=response.status_code, detail=response.text)

    data = response.json()
    return {
        "invoice_id": data.get("id"),
        "invoice_code": data.get("code"),
        "checkout_url": data.get("checkout_url"),
    }


@app.post("/webhooks/paykub")
async def handle_paykub_webhook(
    request: Request,
    x_paykub_signature: str = Header(default=""),
):
    raw_body = await request.body()

    if not verify_paykub_signature(raw_body, x_paykub_signature, PAYKUB_IPN_SECRET):
        raise HTTPException(status_code=401, detail="Invalid HMAC-SHA256 signature")

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="Malformed JSON") from exc

    timestamp = int(payload.get("timestamp", 0))
    if abs(int(time.time()) - timestamp) > MAX_DRIFT_SECONDS:
        raise HTTPException(status_code=400, detail="Webhook timestamp outside 300s replay window")

    invoice = payload.get("invoice") or {}
    invoice_id = str(invoice.get("id", ""))

    if invoice_id and invoice_id in PROCESSED_INVOICE_IDS:
        return {"received": True, "duplicate": True}

    if payload.get("event") == "invoice.paid" and invoice_id:
        PROCESSED_INVOICE_IDS.add(invoice_id)
        # Fulfill order in your database here using invoice["order_id"] / invoice_id

    return {"received": True, "duplicate": False}
