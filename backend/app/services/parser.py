import email
from email import policy
from email.parser import BytesParser
import re
from bs4 import BeautifulSoup

URL_REGEX = re.compile(r'(?:https?://|www\.)[^\s<>"\'\(\)]+', re.IGNORECASE)


def parse_eml_bytes(raw_bytes: bytes) -> dict:
    """
    Parses raw .eml RFC822/MIME byte stream and extracts headers (From, Reply-To, To, Subject),
    plain text, HTML, and embedded URLs.
    """
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    sender = str(msg.get("From", "") or "")
    receiver = str(msg.get("To", "") or "")
    reply_to = str(msg.get("Reply-To", "") or "")
    subject = str(msg.get("Subject", "") or "")
    date = str(msg.get("Date", "") or "")

    # Extract body
    body_text = ""
    html_content = ""
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition", ""))

            if "attachment" in content_disposition:
                payload = part.get_payload(decode=True)
                if payload:
                    attachments.append({"filename": part.get_filename() or "unnamed_attachment", "content": payload})
                continue

            payload = part.get_payload(decode=True)
            if payload:
                charset = part.get_content_charset() or "utf-8"
                decoded = payload.decode(charset, errors="ignore")
                if content_type == "text/plain":
                    body_text += " " + decoded
                elif content_type == "text/html":
                    html_content += " " + decoded
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            charset = msg.get_content_charset() or "utf-8"
            decoded = payload.decode(charset, errors="ignore")
            if msg.get_content_type() == "text/html":
                html_content = decoded
            else:
                body_text = decoded

    # If plain text is empty but HTML is available, strip HTML
    if not body_text.strip() and html_content.strip():
        soup = BeautifulSoup(html_content, "html.parser")
        body_text = soup.get_text(separator=" ")

    # Extract URLs from plain text and HTML hrefs
    urls = set(URL_REGEX.findall(body_text))
    if html_content:
        soup = BeautifulSoup(html_content, "html.parser")
        for a in soup.find_all("a", href=True):
            urls.add(a["href"])

    return {
        "sender": sender.strip(),
        "receiver": receiver.strip(),
        "reply_to": reply_to.strip(),
        "subject": subject.strip(),
        "date": date.strip(),
        "body": body_text.strip(),
        "urls": list(urls),
        "attachments": attachments
    }
