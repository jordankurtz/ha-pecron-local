"""TTLV protocol package for Pecron local transport (vendored copy).

VENDORED COPY of ``custom_components/pecron_local/protocol/__init__.py``.
Only the docstring was extended; the relative imports already keep the
package self-contained. It belongs to the standalone out-of-band
provisioning tool and must never import Home Assistant or the integration
package. Keep it in sync manually with the source file above.

Public API re-exported from submodules:
- framing: packet build, byte stuffing, encrypted packet build
- crypto: AES-CBC, IV derivation, login payload
- fields: TTLV field parsing, kv conversion
- report: session frames (stream extraction), device-report push parsing,
  heartbeat/time-sync builders, write chunking, TSL blob transform
"""
from .crypto import (
    aes_decrypt,
    aes_encrypt,
    build_login_payload,
    decode_auth_key,
    derive_iv,
)
from .fields import extract_iv_from_fields, fields_to_kv, parse_fields
from .framing import (
    CMD_READ,
    build_packet,
    build_read_payload,
    byte_stuff,
    encrypt_packet,
)
from .report import (
    CMD_DATA_REPORT,
    CMD_DATA_REPORT_ACK,
    CMD_HEARTBEAT,
    CMD_HEARTBEAT_CONFIG,
    CMD_READ_RESP,
    CMD_REPORT,
    CMD_TIME_SYNC,
    CMD_TIME_SYNC_ACK,
    CMD_WRITE,
    CMD_WRITE_RESULT,
    build_heartbeat_config_payload,
    build_time_sync_payload,
    chunk_bytes,
    data_report_to_kv,
    decode_number,
    encode_num_item,
    extract_frames,
    held_aa_completes_frame,
    parse_data_report,
    parse_unstuffed,
    parse_write_result,
    tsl_properties_to_blob,
    unstuff_batch,
    unstuff_increment,
    verify_frame,
)

__all__ = [
    "CMD_DATA_REPORT",
    "CMD_DATA_REPORT_ACK",
    "CMD_HEARTBEAT",
    "CMD_HEARTBEAT_CONFIG",
    "CMD_READ",
    "CMD_READ_RESP",
    "CMD_REPORT",
    "CMD_TIME_SYNC",
    "CMD_TIME_SYNC_ACK",
    "CMD_WRITE",
    "CMD_WRITE_RESULT",
    "aes_decrypt",
    "aes_encrypt",
    "build_heartbeat_config_payload",
    "build_login_payload",
    "build_packet",
    "build_read_payload",
    "build_time_sync_payload",
    "byte_stuff",
    "chunk_bytes",
    "data_report_to_kv",
    "decode_auth_key",
    "decode_number",
    "derive_iv",
    "encode_num_item",
    "encrypt_packet",
    "extract_frames",
    "extract_iv_from_fields",
    "fields_to_kv",
    "held_aa_completes_frame",
    "parse_data_report",
    "parse_fields",
    "parse_unstuffed",
    "parse_write_result",
    "tsl_properties_to_blob",
    "unstuff_batch",
    "unstuff_increment",
    "verify_frame",
]
