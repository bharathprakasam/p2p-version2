"""
networking/bluetooth_transport.py
Two layers:
  1. BLE (Bluetooth Low Energy) — discovery via bleak (all platforms)
  2. Classic Bluetooth RFCOMM  — data transfer via PyBluez (Windows/Linux)

Install:
  pip install bleak          # BLE scan — all platforms
  pip install PyBluez        # RFCOMM — Windows/Linux only

Platform notes:
  Windows : Enable Bluetooth in Settings. No admin needed.
  Linux   : sudo usermod -a -G bluetooth $USER  (re-login after)
            sudo systemctl start bluetooth
  macOS   : BLE scan only. RFCOMM not supported via PyBluez.
            Data transfer falls back to Wi-Fi TCP automatically.

Advertising your presence (do once per device):
  Windows : Settings → System → About → Rename PC → "PL-XXXXXXXX"
            Or Bluetooth settings → change device name
  Linux   : bluetoothctl system-alias "PL-XXXXXXXX"
  macOS   : System Preferences → Sharing → Computer Name → "PL-XXXXXXXX"
  (Replace XXXXXXXX with your device_id first 8 chars shown in PhantomLink footer)
"""

import asyncio
import json
import struct
import logging
import platform
import threading
from typing import Optional, Callable, Dict, List

logger = logging.getLogger("phantomlink.bluetooth")

# Unique UUIDs for PhantomLink — hardcoded so all instances recognize each other
PHANTOMLINK_BLE_UUID   = "12345678-1234-5678-1234-56789abcdef0"
PHANTOMLINK_RFCOMM_UUID= "12345678-1234-5678-1234-56789abcdef1"
RFCOMM_CHANNEL         = 4
OS                     = platform.system()


# ── BLE Discovery ─────────────────────────────────────────────────────────────

class BLEDiscovery:
    """
    Scans for nearby BLE devices advertising PhantomLink UUID or name prefix PL-.
    Runs every 10 seconds in asyncio loop.
    """
    def __init__(self, identity, on_peer_found: Callable):
        self._identity     = identity
        self._on_peer_found= on_peer_found
        self._running      = False
        self._seen: set    = set()

    async def start_scanning(self):
        try:
            from bleak import BleakScanner
        except ImportError:
            logger.error("bleak not installed — pip install bleak")
            return

        self._running = True
        logger.info("BLE: scanning for PhantomLink peers…")

        while self._running:
            try:
                # Pass 1: strict UUID filter (works when peer advertises UUID)
                strict = await BleakScanner.discover(
                    timeout=5.0,
                    service_uuids=[PHANTOMLINK_BLE_UUID]
                )
                # Pass 2: name-prefix filter (Windows/macOS fallback)
                all_dev = await BleakScanner.discover(timeout=4.0)
                name_match = [d for d in all_dev
                              if (d.name or "").startswith("PL-")]

                seen_now = {d.address: d for d in (strict + name_match)}

                for addr, device in seen_now.items():
                    if addr in self._seen:
                        continue
                    self._seen.add(addr)
                    name = device.name or "Unknown"
                    # Extract peer_id hint from name "PL-XXXXXXXX"
                    peer_id_hint = name[3:] if name.startswith("PL-") else ""
                    logger.info(f"BLE: found {name} @ {addr}")
                    self._on_peer_found({
                        "ble_address":  addr,
                        "name":         name,
                        "peer_id_hint": peer_id_hint,
                        "rssi":         getattr(device, "rssi", None),
                        "transport":    "bluetooth_ble",
                    })

            except Exception as e:
                logger.warning(f"BLE scan error: {e}")

            await asyncio.sleep(10)

    async def stop(self):
        self._running = False

    async def advertise(self):
        """
        BLE advertising — Linux only via BlueZ.
        Windows/macOS: rename BT device to PL-<device_id[:8]> manually.
        """
        if OS == "Linux":
            logger.info(
                "Linux BLE: to advertise, run once:\n"
                f"  bluetoothctl system-alias 'PL-{self._identity.device_id[:8]}'"
            )
        else:
            logger.info(
                f"BLE advertising: rename your Bluetooth device to "
                f"'PL-{self._identity.device_id[:8]}' in system settings"
            )


# ── RFCOMM Server (incoming connections) ──────────────────────────────────────

class RFCOMMServer:
    """
    Listens for incoming Classic Bluetooth RFCOMM connections.
    Same length-prefixed JSON protocol as TCP — fully compatible.
    Runs in a daemon thread (blocking socket API).
    """
    def __init__(self, identity, db, on_message: Callable, on_connect: Callable):
        self._identity   = identity
        self._db         = db
        self._on_message = on_message
        self._on_connect = on_connect
        self._running    = False
        self._sock       = None

    def start(self):
        if OS == "Darwin":
            logger.info("RFCOMM server: macOS not supported — BLE-only mode")
            return
        t = threading.Thread(target=self._serve, daemon=True)
        t.start()

    def _serve(self):
        try:
            import bluetooth
        except ImportError:
            logger.error("PyBluez not installed — pip install PyBluez")
            return

        try:
            self._sock = bluetooth.BluetoothSocket(bluetooth.RFCOMM)
            self._sock.bind(("", RFCOMM_CHANNEL))
            self._sock.listen(5)

            bluetooth.advertise_service(
                self._sock, "PhantomLink",
                service_id=PHANTOMLINK_RFCOMM_UUID,
                service_classes=[PHANTOMLINK_RFCOMM_UUID,
                                  bluetooth.SERIAL_PORT_CLASS],
                profiles=[bluetooth.SERIAL_PORT_PROFILE],
            )
            logger.info(f"RFCOMM: listening on channel {RFCOMM_CHANNEL}")
            self._running = True

            while self._running:
                try:
                    client_sock, addr = self._sock.accept()
                    logger.info(f"RFCOMM: incoming from {addr}")
                    t = threading.Thread(
                        target=self._handle_client,
                        args=(client_sock, addr),
                        daemon=True
                    )
                    t.start()
                except Exception as e:
                    if self._running:
                        logger.warning(f"RFCOMM accept error: {e}")

        except Exception as e:
            logger.error(f"RFCOMM server failed: {e}")

    def _handle_client(self, sock, addr):
        try:
            # Handshake: read connection_request (same as TCP)
            header = self._recv_exact(sock, 4)
            if not header: return
            length  = struct.unpack(">I", header)[0]
            payload = self._recv_exact(sock, length)
            if not payload: return
            msg = json.loads(payload.decode())

            if msg.get("type") != "connection_request":
                sock.close(); return

            peer_id = msg.get("sender_id", "")
            logger.info(f"RFCOMM: connection_request from {peer_id[:8]} @ {addr}")

            # Fire same callback as TCP _handle_incoming
            self._on_connect({
                "sender_id":   peer_id,
                "peer_id":     peer_id,
                "name":        msg.get("name", "Unknown"),
                "fingerprint": msg.get("fingerprint", ""),
                "public_key":  msg.get("public_key", ""),
                "addr":        list(addr),
                "transport":   "bluetooth_rfcomm",
                # Pass socket ref for approve_connection to use
                "_bt_sock":    sock,
            })

            # Message loop — read until disconnect
            while True:
                h = self._recv_exact(sock, 4)
                if not h: break
                ln = struct.unpack(">I", h)[0]
                pl = self._recv_exact(sock, ln)
                if not pl: break
                m = json.loads(pl.decode())
                self._on_message(peer_id, m, "bluetooth")

        except Exception as e:
            logger.warning(f"RFCOMM client handler: {e}")
        finally:
            try: sock.close()
            except Exception: pass

    def _recv_exact(self, sock, n: int) -> Optional[bytes]:
        buf = b""
        while len(buf) < n:
            try:
                chunk = sock.recv(n - len(buf))
                if not chunk: return None
                buf += chunk
            except Exception: return None
        return buf

    def stop(self):
        self._running = False
        if self._sock:
            try: self._sock.close()
            except Exception: pass


# ── RFCOMM Client (outgoing connections) ──────────────────────────────────────

class RFCOMMClient:
    """Connects to a peer over Classic Bluetooth RFCOMM."""

    def __init__(self, identity):
        self._identity    = identity
        self._sockets: Dict[str, object] = {}   # peer_id → socket

    def connect(self, bt_address: str, peer_id: str,
                on_message: Optional[Callable] = None) -> bool:
        """
        Connect to peer. Returns True on success.
        bt_address: "AA:BB:CC:DD:EE:FF"
        """
        if OS == "Darwin":
            logger.info("RFCOMM client: macOS not supported")
            return False

        try:
            import bluetooth
        except ImportError:
            logger.error("PyBluez not installed — pip install PyBluez")
            return False

        try:
            # Discover channel advertised by peer
            services = bluetooth.find_service(
                uuid=PHANTOMLINK_RFCOMM_UUID, address=bt_address)
            channel = services[0]["port"] if services else RFCOMM_CHANNEL

            sock = bluetooth.BluetoothSocket(bluetooth.RFCOMM)
            sock.connect((bt_address, channel))
            logger.info(f"RFCOMM: connected to {bt_address} ch={channel}")

            # Send connection_request (same handshake as TCP)
            import base64
            msg = {
                "type":        "connection_request",
                "sender_id":   self._identity.device_id,
                "name":        self._identity.name,
                "fingerprint": self._identity.fingerprint,
                "public_key":  base64.b64encode(
                    self._identity.get_public_key_pem()).decode(),
                "transport":   "bluetooth_rfcomm",
            }
            self._send_raw(sock, msg)
            self._sockets[peer_id] = sock

            # Start read loop in thread if callback provided
            if on_message:
                t = threading.Thread(
                    target=self._read_loop,
                    args=(sock, peer_id, on_message),
                    daemon=True
                )
                t.start()

            return True

        except Exception as e:
            logger.error(f"RFCOMM connect to {bt_address} failed: {e}")
            return False

    def _read_loop(self, sock, peer_id: str, on_message: Callable):
        """Background thread: read messages from connected RFCOMM peer."""
        try:
            while True:
                h = self._recv_exact(sock, 4)
                if not h: break
                ln = struct.unpack(">I", h)[0]
                pl = self._recv_exact(sock, ln)
                if not pl: break
                msg = json.loads(pl.decode())
                on_message(peer_id, msg, "bluetooth")
        except Exception as e:
            logger.warning(f"RFCOMM read loop {peer_id[:8]}: {e}")
        finally:
            self._sockets.pop(peer_id, None)

    def send(self, peer_id: str, msg: dict) -> bool:
        sock = self._sockets.get(peer_id)
        if not sock: return False
        try:
            self._send_raw(sock, msg); return True
        except Exception as e:
            logger.warning(f"RFCOMM send {peer_id[:8]}: {e}")
            self._sockets.pop(peer_id, None); return False

    def _send_raw(self, sock, data: dict):
        payload = json.dumps(data).encode()
        sock.send(struct.pack(">I", len(payload)) + payload)

    def _recv_exact(self, sock, n: int) -> Optional[bytes]:
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk: return None
            buf += chunk
        return buf

    def disconnect(self, peer_id: str):
        sock = self._sockets.pop(peer_id, None)
        if sock:
            try: sock.close()
            except Exception: pass


# ── Unified BluetoothManager ───────────────────────────────────────────────────

class BluetoothManager:
    """
    Single entry point — combines BLE discovery + RFCOMM transfer.

    Wired into P2PNode:
        self._bt = BluetoothManager(identity, db)
        self._bt.on_peer_found      = self._handle_bt_peer_found
        self._bt.on_message         = self._handle_bt_message
        self._bt.on_connect_request = self.on_connection_request
        await self._bt.start()
    """

    def __init__(self, identity, db):
        self._identity = identity
        self._db       = db

        self.on_peer_found:      Optional[Callable] = None
        self.on_message:         Optional[Callable] = None
        self.on_connect_request: Optional[Callable] = None

        self._ble    = BLEDiscovery(identity, self._on_ble_found)
        self._server = RFCOMMServer(
            identity, db,
            on_message=self._on_rfcomm_msg,
            on_connect=self._on_rfcomm_connect,
        )
        self._client = RFCOMMClient(identity)

        # bt_address → peer_id (built during discovery/connect)
        self._addr_to_peer: Dict[str, str] = {}

    async def start(self):
        logger.info(f"BluetoothManager: starting on {OS}")
        self._server.start()
        asyncio.create_task(self._ble.start_scanning())
        asyncio.create_task(self._ble.advertise())

    async def stop(self):
        await self._ble.stop()
        self._server.stop()

    def connect_to_peer(self, bt_address: str, peer_id: str) -> bool:
        """Called from UI (bluetooth_view connect button)."""
        success = self._client.connect(
            bt_address, peer_id,
            on_message=self._on_rfcomm_msg_with_id
        )
        if success:
            self._addr_to_peer[bt_address] = peer_id
        return success

    def send_message(self, peer_id: str, msg: dict) -> bool:
        """Send any JSON message dict over RFCOMM."""
        return self._client.send(peer_id, msg)

    # ── Internal callbacks ───────────────────────────────────────────────────

    def _on_ble_found(self, info: dict):
        if self.on_peer_found:
            self.on_peer_found(info)

    def _on_rfcomm_connect(self, info: dict):
        """Incoming RFCOMM connection → fire same callback as TCP."""
        if self.on_connect_request:
            self.on_connect_request(info)

    def _on_rfcomm_msg(self, peer_id: str, msg: dict, transport: str):
        if self.on_message:
            self.on_message(peer_id, msg)

    def _on_rfcomm_msg_with_id(self, peer_id: str, msg: dict, transport: str):
        """Read-loop callback for outgoing RFCOMM connections."""
        if self.on_message:
            self.on_message(peer_id, msg)

    # ── Utility ──────────────────────────────────────────────────────────────

    @staticmethod
    def get_paired_devices() -> List[Dict]:
        """Return nearby Classic BT devices (8s scan)."""
        if OS == "Darwin": return []
        try:
            import bluetooth
            nearby = bluetooth.discover_devices(
                duration=8, lookup_names=True, flush_cache=True)
            return [{"address": a, "name": n} for a, n in nearby]
        except Exception as e:
            logger.warning(f"BT device scan: {e}"); return []

    @staticmethod
    def check_bluetooth_available() -> tuple:
        """Returns (available: bool, reason: str)."""
        try:
            import bleak; ble_ok = True      # noqa
        except ImportError:
            ble_ok = False

        try:
            import bluetooth; rfcomm_ok = True  # noqa
        except ImportError:
            rfcomm_ok = False

        if not ble_ok and not rfcomm_ok:
            return False, "Neither bleak nor PyBluez installed"
        if not ble_ok:
            return True, "RFCOMM only — pip install bleak for BLE"
        if not rfcomm_ok:
            return True, "BLE scan only — pip install PyBluez for RFCOMM data transfer"
        return True, "Full Bluetooth: BLE discovery + RFCOMM data transfer"
