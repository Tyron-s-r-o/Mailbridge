import base64
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Annotated
from fastmcp.exceptions import ToolError
from pydantic import BaseModel, ConfigDict, Field

MAX_BYTES = 10 * 1024 * 1024


class File(BaseModel):
    model_config = ConfigDict(extra="forbid")
    filename: str = Field(min_length=1, max_length=180)
    content_base64: str = Field(max_length=14000000)


class Reference(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message_key: str
    attachment_index: int = Field(ge=1)
    folder: str = "INBOX"


Files = Annotated[list[File | Reference], Field(max_length=5)]


def part_data(msg, index):
    part = next(
        (part for n, part in enumerate(msg.iter_attachments(), 1) if n == index), None
    )
    if part is None:
        raise ToolError("Invalid attachment index. Use read_mail first.")
    data = part.get_payload(decode=True)
    if not data or len(data) > MAX_BYTES:
        raise ToolError("Empty, nested or oversized attachment (10 MiB limit)")
    return part, data


def extract(msg, index, page, offset):
    part, data = part_data(msg, index)
    if page < 1 or offset < 0:
        raise ToolError("Invalid page or offset")
    if data.startswith(b"%PDF-"):
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(Path(__file__).with_name("pdf_text.py")),
                    str(page),
                    str(offset),
                ],
                input=data,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=True,
                env={},
            )
            result = json.loads(proc.stdout)
        except (subprocess.SubprocessError, ValueError):
            raise ToolError("Cannot extract PDF within limits") from None
    elif part.get_content_type() in ("text/plain", "text/csv") or (
        part.get_filename() or ""
    ).lower().endswith((".txt", ".csv")):
        if page != 1:
            raise ToolError("Text files have only one page")
        try:
            text = data.decode(
                part.get_content_charset() or "utf-8-sig", errors="replace"
            )
        except LookupError:
            text = data.decode("utf-8", errors="replace")
        result = dict(
            page=1, pages=1, text=text[offset : offset + 16000], length=len(text)
        )
    else:
        raise ToolError("Supported formats: PDF, TXT, CSV")
    return dict(
        filename=part.get_filename(), attachment_index=index, offset=offset, **result
    )


def prepare(files, fetch):
    result = []
    total = 0
    for item in files:
        if isinstance(item, Reference):
            msg, _ = fetch(item.folder, item.message_key)
            part, data = part_data(msg, item.attachment_index)
            filename = part.get_filename()
        else:
            filename = item.filename
            try:
                data = base64.b64decode(item.content_base64, validate=True)
            except ValueError:
                raise ToolError("Invalid base64 attachment") from None
        total += len(data)
        if not data or total > MAX_BYTES or len(result) >= 5:
            raise ToolError("Use 1–5 nonempty attachments totaling at most 10 MiB")
        if (
            not filename
            or len(filename) > 180
            or re.search(r"[\\/\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", filename)
        ):
            raise ToolError("Invalid attachment filename")
        result.append(
            dict(
                filename=filename,
                size=len(data),
                content_base64=base64.b64encode(data).decode(),
            )
        )
    return result
