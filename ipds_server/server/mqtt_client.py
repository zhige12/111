"""MQTT client — manages connection, subscribe, publish and auto-reconnect."""

import asyncio
import hashlib
import json
import logging
import uuid
from typing import Callable, Optional

import paho.mqtt.client as mqtt
from paho.mqtt.enums import CallbackAPIVersion

logger = logging.getLogger(__name__)


class MqttClient:
    """Wraps paho-mqtt client with IPDS-specific defaults."""

    def __init__(self, config):
        self.config = config
        self._client: Optional[mqtt.Client] = None
        self._connected = False
        self._reconnect_delay: int = 5
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self.on_message: Optional[Callable[[str, bytes], None]] = None
        self._subscribe_topics: list[str] = ["ebs/plat2dev", "/will_topic"]

    def start(self):
        """Create client, configure callbacks, connect and start loop."""
        import threading
        cfg = self.config

        self._loop = asyncio.get_event_loop()

        self._client = mqtt.Client(
            callback_api_version=CallbackAPIVersion.VERSION2,
            client_id=uuid.uuid4().hex[:16],
            protocol=mqtt.MQTTv311,
        )
        self._client.username_pw_set(cfg.mqtt_username, cfg.mqtt_password)

        self._client.will_set(
            topic="/will_topic",
            payload="will_message",
            qos=2,
            retain=False,
        )

        self._client.on_connect = self._on_connect
        self._client.on_disconnect = self._on_disconnect
        self._client.on_message = self._on_message_raw

        self._client.loop_start()

        try:
            self._client.connect(cfg.mqtt_host, cfg.mqtt_port, keepalive=cfg.mqtt_keepalive)
            logger.info(
                f"MQTT client started — {cfg.mqtt_host}:{cfg.mqtt_port} "
                f"user={cfg.mqtt_username}"
            )
        except Exception as e:
            logger.warning(
                f"MQTT connect failed ({cfg.mqtt_host}:{cfg.mqtt_port}): {e} — "
                f"will retry in background"
            )

    def _schedule_reconnect(self):
        """Schedule a reconnect attempt after delay (called from paho thread)."""
        import threading

        def _do_reconnect():
            try:
                self._client.reconnect()
            except Exception as e:
                logger.debug(f"MQTT reconnect failed: {e}")

        timer = threading.Timer(self._reconnect_delay, _do_reconnect)
        timer.daemon = True
        timer.start()

    def stop(self):
        """Disconnect and stop background loop."""
        if self._client:
            self._client.loop_stop()
            self._client.disconnect()
            logger.info("MQTT client stopped")

    def publish(self, topic: str, payload: dict | bytes):
        """Publish a message. Accepts dict (auto JSON-encode) or raw bytes."""
        if not self._client:
            logger.warning("MQTT publish called before start()")
            return

        if isinstance(payload, dict):
            payload = json.dumps(payload, ensure_ascii=False).encode("utf-8")

        if self.config.mqtt_log_enabled:
            logger.info(f"MQTT PUB [{topic}] => {payload[:200]}")

        self._client.publish(topic, payload, qos=1)

    @property
    def is_connected(self) -> bool:
        return self._connected

    # ── paho callbacks ───────────────────────────────────────────

    def _on_connect(self, client, userdata, flags, rc, properties=None):
        if rc == 0:
            self._connected = True
            logger.info("MQTT connected")
            for t in self._subscribe_topics:
                client.subscribe(t, qos=1)
                logger.debug(f"MQTT subscribed: {t}")
        else:
            logger.error(f"MQTT connect failed, rc={rc}")

    def _on_disconnect(self, client, userdata, flags, rc, properties=None):
        self._connected = False
        if rc == 0:
            logger.info("MQTT disconnected (clean)")
        else:
            logger.warning(
                f"MQTT unexpected disconnect, rc={rc} — "
                f"will retry in {self._reconnect_delay}s"
            )
            self._schedule_reconnect()

    def _on_message_raw(self, client, userdata, message: mqtt.MQTTMessage):
        topic = message.topic
        payload = message.payload

        if self.config.mqtt_log_enabled:
            logger.info(f"MQTT RECV [{topic}] <= {payload[:200]}")

        if topic == "/will_topic":
            return

        if self.on_message:
            try:
                self.on_message(topic, payload)
            except Exception as e:
                logger.exception(f"MQTT message handler error: {e}")

    # ── helpers ───────────────────────────────────────────────────

    @staticmethod
    def verify_md5(uuid_str: str, secret: str, secret_key: str) -> bool:
        """Verify MD5(uuid + secret_key) == secret."""
        expected = hashlib.md5((uuid_str + secret_key).encode("utf-8")).hexdigest()
        return expected == secret

    @staticmethod
    def build_topic(*parts: str) -> str:
        return "/".join(parts)
