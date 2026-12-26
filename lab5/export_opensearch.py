import json
from pathlib import Path
import subprocess
import sys


LAB_DIR = Path(__file__).resolve().parent
ROLE_NAMES = ("logs_writer", "logs_reader", "cluster_admin")


def fetch_json(endpoint):
    command = [
        "multipass", "exec", "iac-lab1", "--",
        "sudo", "-n",
        "curl",
        "--silent",
        "--show-error",
        "--fail",
        "--insecure",
        "--connect-timeout", "5",
        "--max-time", "20",
        "--cert", "/etc/opensearch/kirk.pem",
        "--key", "/etc/opensearch/kirk-key.pem",
        f"https://127.0.0.1:9200{endpoint}",
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=30,
    )

    if result.returncode != 0:
        details = result.stderr.strip()
        raise RuntimeError(f"Ошибка запроса {endpoint}: {details}")

    return json.loads(result.stdout)


def main():
    all_roles = fetch_json("/_plugins/_security/api/roles")

    missing = [name for name in ROLE_NAMES if name not in all_roles]
    if missing:
        raise RuntimeError(
            "В OpenSearch отсутствуют роли: " + ", ".join(missing)
        )

    streams_response = fetch_json("/_data_stream/logs")
    stream_names = [
        stream["name"]
        for stream in streams_response.get("data_streams", [])
    ]

    if "logs" not in stream_names:
        raise RuntimeError("В OpenSearch не найден data stream logs")

    document = {
        "opensearch": {
            "roles": {
                name: all_roles[name]
                for name in ROLE_NAMES
            },
            "data_streams": stream_names,
        }
    }

    output = LAB_DIR / "data" / "opensearch.json"
    output.parent.mkdir(parents=True, exist_ok=True)

    temporary = output.with_suffix(".json.tmp")
    try:
        temporary.write_text(
            json.dumps(document, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)

    print("Данные получены из работающего OpenSearch.")
    print("Роли:", ", ".join(ROLE_NAMES))
    print("Data streams:", ", ".join(stream_names))
    print("Сохранено:", output)


if __name__ == "__main__":
    try:
        main()
    except (
        RuntimeError,
        OSError,
        ValueError,
        subprocess.TimeoutExpired,
    ) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        sys.exit(1)