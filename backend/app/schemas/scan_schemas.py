from pydantic import BaseModel, Field
from typing import List, Optional


class TextScanRequest(BaseModel):
    sender: Optional[str] = Field(default="", max_length=500, description="Sender email address or display name")
    reply_to: Optional[str] = Field(default="", max_length=500, description="Reply-To header address if present")
    subject: Optional[str] = Field(default="", max_length=1000, description="Email subject line")
    body: str = Field(..., max_length=50_000, description="Email body text or content (max 50,000 chars)")
    urls: Optional[List[str]] = Field(default_factory=list, description="Optional list of extracted URLs")


class URLScanRequest(BaseModel):
    url: str = Field(..., max_length=2048, description="URL to scan for phishing heuristics")


class ScanConfidence(BaseModel):
    phishing_percentage: float
    legitimate_percentage: float


class ExtractedMetadata(BaseModel):
    sender: str
    reply_to: str
    subject: str
    url_count: int
    detected_urls: List[str]


class ScanResponse(BaseModel):
    verdict: str
    threat_level: str
    confidence: ScanConfidence
    extracted_metadata: ExtractedMetadata
    threat_indicators: List[str]
    positive_indicators: List[str]
    model_used: str
