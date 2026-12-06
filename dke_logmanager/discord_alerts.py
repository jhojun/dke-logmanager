"""Send one webhook digest per ten-minute boundary; commit consumed offsets after receipt."""
import json
from pathlib import Path
import signal
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from .discord_bot import wait_secrets
from .discord_digest import Digest, INTERVAL, next_boundary


READY = Path("/tmp/discord-ready")
RECEIPT = Path("/tmp/discord-alert-delivery.json")


def deliver(payload):
    hook = Path("/run/discord/webhook").read_text().strip()
    request = Request(hook + "?wait=true", data=json.dumps(payload).encode(),
                      headers={"Content-Type": "application/json", "User-Agent": "DKE-LogManager/1.0"})
    with urlopen(request, timeout=10) as response:
        message = json.load(response)
    if not message.get("id"):
        raise OSError("Discord returned no message receipt")
    return message


def send_digest(payload):
    # Bound retries before Kafka's poll deadline. Uncommitted input is replayed on restart.
    deadline = time.monotonic() + 120
    while True:
        try:
            return deliver(payload)
        except HTTPError as exc:
            delay = 10
            if exc.code == 429:
                try:
                    delay = float(json.load(exc).get("retry_after", delay))
                except (ValueError, TypeError):
                    pass
            print("Discord delivery deferred", exc.code, flush=True)
        except OSError:
            delay = 8
        if time.monotonic() + delay >= deadline:
            raise RuntimeError("Discord receipt unavailable; Kafka offsets remain uncommitted")
        time.sleep(max(1, delay))


def main():
    from confluent_kafka import Consumer, KafkaException, TopicPartition
    wait_secrets(["webhook"])
    consumer = Consumer({"bootstrap.servers": "broker-0:9092,broker-1:9092,broker-2:9092",
                         "group.id": "dke-discord-alerts-v1", "auto.offset.reset": "latest",
                         "enable.auto.commit": False, "enable.auto.offset.store": False,
                         "isolation.level": "read_committed"})
    digest = Digest()
    offsets = {}
    start = end = None
    running = True

    def stop(*_):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)

    def assigned(client, partitions):
        nonlocal digest, start, end
        digest = Digest()
        offsets.clear()
        if not partitions:
            start = None
            READY.unlink(missing_ok=True)
            return
        start = time.time()
        end = next_boundary(start)
        READY.touch()

    def revoked(client, partitions):
        nonlocal start
        start = None
        READY.unlink(missing_ok=True)

    consumer.subscribe(["dke.logs.alerts", "dke.host.audit"], on_assign=assigned,
                       on_revoke=revoked, on_lost=revoked)
    try:
        while running:
            now = time.time()
            if start is not None and now >= end:
                payload = digest.payload(start, end)
                message = send_digest(payload)
                # 'wait=true' returns the actual message object Discord accepted.
                embed = message.get("embeds", [{}])[0]
                receipt = {"at": int(time.time()), "acknowledged": True, "event_count": digest.event_count(),
                           "interval_seconds": INTERVAL, "window_start": int(start), "window_end": end,
                           "error_count": digest.levels["ERROR"], "warn_count": digest.levels["WARN"],
                           "auth_count": digest.auth_count(), "embed_title": embed.get("title"),
                           "fields": [field["name"] for field in embed.get("fields", [])]}
                RECEIPT.with_suffix(".tmp").write_text(json.dumps(receipt, ensure_ascii=False))
                RECEIPT.with_suffix(".tmp").replace(RECEIPT)
                if offsets:
                    positions = [TopicPartition(topic, partition, offset)
                                 for (topic, partition), offset in offsets.items()]
                    results = consumer.commit(offsets=positions, asynchronous=False)
                    if any(partition.error for partition in results):
                        raise RuntimeError("Alert digest offset commit failed")
                offsets.clear()
                digest = Digest()
                start = end
                now = time.time()
                end = next_boundary(max(now, start))
            timeout = min(1, max(0, end - now)) if start is not None else 1
            for msg in consumer.consume(256, timeout=timeout):
                if msg.error():
                    raise KafkaException(msg.error())
                key = (msg.topic(), msg.partition())
                if msg.offset() < offsets.get(key, 0):
                    continue
                digest.add(msg.topic(), json.loads(msg.value()))
                offsets[key] = msg.offset() + 1
    finally:
        consumer.close()


if __name__ == "__main__":
    main()
