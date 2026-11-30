import argparse
import getpass
import io
import json
import os
import uuid
import wave
from typing import Any

import httpx


def _wav_bytes(duration_seconds: int = 2, sample_rate: int = 16000) -> bytes:
    output = io.BytesIO()
    with wave.open(output, "wb") as audio:
        audio.setnchannels(1)
        audio.setsampwidth(2)
        audio.setframerate(sample_rate)
        audio.writeframes(b"\x00\x00" * sample_rate * duration_seconds)
    return output.getvalue()


def _data(response: httpx.Response, operation: str) -> Any:
    if response.is_error:
        raise SystemExit(f"{operation} failed with HTTP {response.status_code}")
    try:
        return response.json()["data"]
    except (ValueError, KeyError, TypeError) as exc:
        raise SystemExit(f"{operation} returned an unexpected response") from exc


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Create and upload a short WAV episode using the demo seed account"
    )
    parser.add_argument("--base-url", default="http://localhost:8000")
    parser.add_argument("--username", default="alice@podclub.io")
    parser.add_argument(
        "--password",
        default=os.getenv("PODCLUB_DEMO_PASSWORD"),
        help="If omitted, the password is prompted securely",
    )
    args = parser.parse_args()
    password = args.password or getpass.getpass("Demo account password: ")

    try:
        with httpx.Client(base_url=args.base_url.rstrip("/"), timeout=60) as client:
            login = client.post(
                "/auth/login",
                data={"username": args.username, "password": password},
            )
            if login.is_error:
                raise SystemExit(f"Login failed with HTTP {login.status_code}")
            try:
                token_data = login.json()
            except ValueError as exc:
                raise SystemExit("Login returned an unexpected response") from exc
            headers = {"Authorization": f"Bearer {token_data['access_token']}"}

            clubs_response = client.get(
                "/podclubs",
                params={"mine": "true", "limit": 100},
                headers=headers,
            )
            clubs = _data(clubs_response, "Loading demo clubs")
            club = next(
                (item for item in clubs if item["name"] == "PodClub Demo One"),
                None,
            )
            if club is None:
                raise SystemExit(
                    "PodClub Demo One was not found. Run "
                    "'python -m app.commands.seed --dummy' first."
                )

            podcasts_response = client.get(
                "/podcasts",
                params={"podclub_id": club["id"], "limit": 100},
                headers=headers,
            )
            podcasts = _data(podcasts_response, "Loading demo podcasts")
            podcast = next(
                (
                    item
                    for item in podcasts
                    if item["title"] == "PodClub Demo Podcast One"
                ),
                None,
            )
            if podcast is None:
                raise SystemExit(
                    "PodClub Demo Podcast One was not found. Run "
                    "'python -m app.commands.seed --dummy' first."
                )

            filename = f"upload-test-{uuid.uuid4().hex[:8]}.wav"
            signed_response = client.post(
                "/uploads/sign",
                json={
                    "kind": "audio",
                    "podclub_id": club["id"],
                    "filename": filename,
                    "content_type": "audio/wav",
                },
                headers=headers,
            )
            signed = _data(signed_response, "Signing audio upload")

            upload_response = httpx.put(
                signed["signed_url"],
                content=_wav_bytes(),
                headers={"Content-Type": "audio/wav"},
                timeout=60,
            )
            if upload_response.is_error:
                raise SystemExit(
                    f"Uploading WAV failed with HTTP {upload_response.status_code}"
                )

            episode_response = client.post(
                "/episodes",
                json={
                    "podcast_id": podcast["id"],
                    "title": f"Upload test {uuid.uuid4().hex[:8]}",
                    "description": "Generated two-second WAV upload smoke test.",
                    "audio_url": signed["path"],
                    "duration": 2,
                },
                headers=headers,
            )
            episode = _data(episode_response, "Creating test episode")
            print(
                json.dumps(
                    {
                        "status": "uploaded",
                        "podclub": club["name"],
                        "podcast": podcast["title"],
                        "episode_uid": episode.get("uid"),
                        "storage_path": signed["path"],
                    },
                    indent=2,
                )
            )
    except httpx.RequestError as exc:
        raise SystemExit(
            f"Request failed while testing upload ({type(exc).__name__})"
        ) from exc


if __name__ == "__main__":
    main()
