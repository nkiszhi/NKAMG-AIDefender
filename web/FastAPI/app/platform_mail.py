"""SMTP delivery configured outside the source checkout."""

import json
import os
import smtplib
import ssl
from dataclasses import dataclass, field
from email.message import EmailMessage
from pathlib import Path


def default_mail_config_path():
    return Path(os.environ.get("LOCALAPPDATA", Path.home() / ".config")) / "AIDefender" / "private" / "smtp.json"


@dataclass(frozen=True)
class MailSettings:
    host: str
    port: int
    username: str
    sender: str
    password: str = field(repr=False)

    @classmethod
    def from_file(cls, path=None):
        config_path = Path(path or os.environ.get("AIDEFENDER_SMTP_CONFIG", default_mail_config_path()))
        values = json.loads(config_path.read_text(encoding="utf-8"))
        settings = cls(**values)
        settings.validate()
        return settings

    def validate(self):
        if not self.host or not self.username or not self.password or not 1 <= self.port <= 65535:
            raise ValueError("Incomplete SMTP configuration")
        if any(character in self.sender for character in "\r\n") or "@" not in self.sender:
            raise ValueError("Invalid SMTP sender")


def send_mail(settings, recipient, subject, body, *, message_id=None, csv_attachment=None):
    settings.validate()
    message = EmailMessage()
    message["From"] = settings.sender
    message["To"] = recipient
    message["Subject"] = subject
    if message_id is not None:
        message["Message-ID"] = message_id
    message.set_content(body)
    if csv_attachment is not None:
        filename, contents = csv_attachment
        message.add_attachment(contents, maintype='text', subtype='csv', filename=filename,
                               params={'charset': 'utf-8'})
    with smtplib.SMTP_SSL(settings.host, settings.port, timeout=20, context=ssl.create_default_context()) as client:
        client.login(settings.username, settings.password)
        refused = client.send_message(message)
        if refused:
            raise smtplib.SMTPRecipientsRefused(refused)
