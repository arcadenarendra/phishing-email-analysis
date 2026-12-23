"""Offline evidence extraction for a local EML. Does not open links or query DNS."""

import argparse
import base64
import hashlib
import os
import re
import sys
from datetime import timezone
from email import policy
from email.message import Message
from email.parser import BytesParser
from email.utils import parseaddr, parsedate_to_datetime
from pathlib import Path


URL_PATTERN = re.compile(r"""(?i)\bhttps?://[^\s<>"']+""")


def defang(value: str) -> str:
    """Defang URL schemes without depending on their original letter case."""
    value = re.sub(
        r"(?i)\bhttps?://",
        lambda match: (
            "hxxps://"
            if match.group(0).lower().startswith("https")
            else "hxxp://"
        ),
        value,
    )
    return re.sub(r"(?<!\[)\.(?!\])", "[.]", value)


def extract_urls(text: str) -> set[str]:
    """Return unique URLs with common trailing sentence punctuation removed."""
    return {url.rstrip(".,;") for url in URL_PATTERN.findall(text)}


def defang_urls(text: str) -> str:
    """Defang URLs within text while preserving surrounding text."""
    return URL_PATTERN.sub(lambda match: defang(match.group(0)), text)


def relaxed_body(body: bytes) -> bytes:
    """RFC 6376 relaxed body canonicalization (CRLF-normalized)."""
    lines = [
        re.sub(rb"[ \t]+", b" ", line).rstrip(b" ")
        for line in re.split(rb"\r?\n", body)
    ]
    while lines and not lines[-1]:
        lines.pop()
    return b"\r\n".join(lines) + (b"\r\n" if lines else b"")


def tags(header: object) -> dict[str, str]:
    return dict(
        (name.strip(), value.strip())
        for name, value in (
            item.split("=", 1)
            for item in str(header).split(";")
            if "=" in item
        )
    )


def _date_utc(message: Message) -> str:
    date_header = message.get("Date")
    if not date_header:
        return "missing"
    try:
        parsed_date = parsedate_to_datetime(str(date_header))
    except (TypeError, ValueError, OverflowError):
        return "invalid"
    if parsed_date is None or parsed_date.tzinfo is None:
        return "invalid"
    return parsed_date.astimezone(timezone.utc).isoformat()


def _attachment_details(message: Message) -> list[tuple[str, str]]:
    attachments = []
    for part in message.walk():
        if part.get_content_disposition() != "attachment" and not part.get_filename():
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            attachments.append((part.get_filename() or "(unnamed)", "unavailable"))
            continue
        digest = hashlib.sha256(payload).hexdigest()
        attachments.append((part.get_filename() or "(unnamed)", digest))
    return attachments


def _body_text(message: Message) -> tuple[list[str], list[str]]:
    text_parts = []
    warnings = []
    for part in message.walk():
        if part.get_content_type() not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except (LookupError, UnicodeError, TypeError, ValueError) as error:
            warnings.append(
                "Could not decode a {} MIME part: {}".format(
                    part.get_content_type(), error
                )
            )
            continue
        if isinstance(content, str):
            text_parts.append(content)
    return text_parts, warnings


def analyze_email(raw: bytes) -> str:
    """Analyze EML bytes and return a privacy-conscious plain-text report."""
    if not raw:
        raise ValueError("input EML is empty")
    message = BytesParser(policy=policy.default).parsebytes(raw)
    lines = [
        "EVIDENCE  |  OFFLINE EML INSPECTION",
        "SHA-256: " + hashlib.sha256(raw).hexdigest(),
        "Size: {} bytes".format(len(raw)),
        "Subject: {}".format(defang_urls(str(message.get("Subject", "")))),
    ]
    name, address = parseaddr(str(message.get("From", "")))
    lines.extend(
        [
            "From: {} <{}>".format(name, defang(address)),
            "Return-Path: {}".format(
                defang(parseaddr(str(message.get("Return-Path", "")))[1])
            ),
            "Reply-To: {}".format(
                "present (not printed)" if message.get("Reply-To") else "absent"
            ),
            "Date (UTC): " + _date_utc(message),
            "Recipient and message identifiers: omitted",
            "",
            "RECEIVER AUTHENTICATION  |  mx.google.com",
        ]
    )

    results = [
        str(result)
        for result in message.get_all("Authentication-Results", [])
        if str(result).strip().lower().startswith("mx.google.com;")
    ]
    if len(results) != 1:
        lines.append("Expected exactly one matching header; investigate manually.")
    else:
        auth = results[0]
        for method in ("spf", "dkim", "dmarc"):
            match = re.search(r"\b" + method + r"=([a-z]+)", auth, re.I)
            lines.append(
                method.upper()
                + ": "
                + (match.group(1).lower() if match else "not reported")
            )
        for prop in ("smtp.mailfrom", "header.i", "header.s", "header.from"):
            match = re.search(re.escape(prop) + r"=([^;\s]+)", auth, re.I)
            if match:
                value = match.group(1)
                lines.append(
                    prop + ": " + (value if prop.lower() == "header.s" else defang(value))
                )
        match = re.search(r"dmarc=\w+\s*\(([^)]+)\)", auth, re.I)
        if match:
            lines.append("DMARC policy detail: " + match.group(1))
        spf = str(message.get("Received-SPF", ""))
        ip = re.search(r"client-ip=([0-9.]+)", spf, re.I)
        if ip:
            lines.append("SPF client IP: " + defang(ip.group(1)))

    signature = message.get("DKIM-Signature")
    signature_tags = tags(signature) if signature else {}
    lines.extend(["", "LOCAL BODY HASH CHECK  |  NOT FULL DKIM VERIFICATION"])
    separator = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
    if (
        signature_tags.get("a") == "rsa-sha256"
        and signature_tags.get("c", "").endswith("/relaxed")
        and "l" not in signature_tags
        and separator in raw
    ):
        computed = base64.b64encode(
            hashlib.sha256(relaxed_body(raw.split(separator, 1)[1])).digest()
        ).decode()
        lines.extend(
            [
                "Canonicalization: " + signature_tags["c"],
                "Expected bh: " + signature_tags.get("bh", "not reported"),
                "Computed bh: " + computed,
                "Body hash: "
                + ("MATCH" if computed == signature_tags.get("bh") else "MISMATCH"),
            ]
        )
    else:
        lines.append("Not checked: unsupported signature or body layout.")

    attachments = _attachment_details(message)
    body_parts, warnings = _body_text(message)
    urls = set()
    for body in body_parts:
        urls.update(extract_urls(body))

    lines.extend(
        [
            "",
            "MIME AND URL REVIEW",
            "MIME types: " + ", ".join(part.get_content_type() for part in message.walk()),
            "Attachments: {}".format(len(attachments)),
        ]
    )
    for filename, digest in attachments:
        if digest == "unavailable":
            lines.append("Attachment SHA-256 ({}): unavailable".format(filename))
        else:
            lines.append("Attachment SHA-256 ({}): {}".format(filename, digest))
    lines.extend(defang(url) for url in sorted(urls))
    for warning in warnings:
        lines.append("Warning: " + warning)
    lines.append("No network requests or live link interaction performed.")
    return "\n".join(lines) + "\n"


def _style(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return "\033[{}m{}\033[0m".format(code, text)


def format_terminal(report: str, color: bool = False) -> str:
    """Format the plain-text report for comfortable terminal reading."""
    formatted = []
    for index, line in enumerate(report.rstrip("\n").splitlines()):
        if not line:
            formatted.append("")
            continue
        if index == 0:
            formatted.append(_style(line, "1;36", color))
            formatted.append(_style("=" * len(line), "36", color))
            continue
        if " | " in line and line == line.upper():
            if formatted and formatted[-1]:
                formatted.append("")
            formatted.append(_style(line, "1;34", color))
            continue
        if line.startswith("Warning:") or line.startswith("Expected exactly"):
            formatted.append("  " + _style(line, "33", color))
            continue
        if line.startswith(("SPF: ", "DKIM: ", "DMARC: ", "Body hash: ")):
            label, value = line.split(": ", 1)
            status_color = (
                "32" if value.lower() in ("pass", "match")
                else "31" if value.lower() in ("fail", "mismatch")
                else "33"
            )
            label_text = (label + ":").ljust(24)
            formatted.append(
                "  {}  {}".format(
                    _style(label_text, "1;36", color),
                    _style(value, status_color, color),
                )
            )
            continue
        if line.startswith(("hxxp://", "hxxps://")):
            formatted.append("  " + _style(line, "35", color))
            continue
        if ": " in line:
            label, value = line.split(": ", 1)
            label_text = label + ":"
            if len(label_text) < 24:
                label_text = label_text.ljust(24)
            formatted.append(
                "  {}  {}".format(_style(label_text, "36", color), value)
            )
            continue
        if line.startswith("No network requests"):
            formatted.append(_style(line, "2", color))
            continue
        formatted.append(line)
    return "\n".join(formatted) + "\n"


def _supports_color(stream: object) -> bool:
    if not stream.isatty() or "NO_COLOR" in os.environ:
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    if sys.platform != "win32":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle
        handle.argtypes = [ctypes.c_ulong]
        handle.restype = ctypes.c_void_p
        console = handle(-11)
        mode = ctypes.c_ulong()
        get_mode = kernel32.GetConsoleMode
        get_mode.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        get_mode.restype = ctypes.c_int
        if not get_mode(console, ctypes.byref(mode)):
            return False
        set_mode = kernel32.SetConsoleMode
        set_mode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        set_mode.restype = ctypes.c_int
        return bool(set_mode(console, mode.value | 0x0004))
    except (AttributeError, OSError):
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="path to a local .eml file")
    parser.add_argument(
        "--no-color", action="store_true", help="disable colored terminal output"
    )
    args = parser.parse_args(argv)
    try:
        raw = args.file.read_bytes()
    except OSError as error:
        parser.error("could not read {}: {}".format(args.file, error))
    try:
        report = analyze_email(raw)
    except (TypeError, ValueError) as error:
        parser.error("could not parse {}: {}".format(args.file, error))
    sys.stdout.write(
        format_terminal(report, color=not args.no_color and _supports_color(sys.stdout))
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
