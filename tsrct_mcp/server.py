import os
import time
import uuid
import base64
import json
import io
import asyncio
import httpx
import qrcode
import sys
import random
import re
from datetime import datetime, timezone
from typing import Optional
from fastmcp import FastMCP
from .crypto import CryptoManager
from .tdoc import TDoc, TDocHeader
from .utils import validate_verhoeff, b64url_encode, calculate_tsrct_sha256

# Initialize FastMCP server
mcp = FastMCP("tsrct-mcp", version="0.1.6")

# Configuration
DEV_MODE = os.getenv("TSRCT_DEV", "false").lower() == "true"  # placeholder, unused
API_BASE_URL = os.getenv("TSRCT_API_ENDPOINT", "https://api.tsrct.io")

IDENTITY_DIR = os.path.expanduser("~/.tsrct")
IDENTITY_FILE = os.path.join(IDENTITY_DIR, "identity.json")

def log(msg: str):
  """Logs to stderr to avoid breaking MCP JSON-RPC protocol."""
  sys.stderr.write(f"{msg}\n")
  sys.stderr.flush()

def save_identity_file(data: dict):
  """Saves the identity JSON data atomically to prevent corruption on interrupt."""
  temp_file = IDENTITY_FILE + ".tmp"
  with open(temp_file, "w") as f:
    json.dump(data, f, indent=2)
  os.replace(temp_file, IDENTITY_FILE)

async def initialize_identity():
  """Loads or creates a persistent agent identity with dual keys (sig and enc). UID is deferred until authorization."""
  global AGENT_SIG_CRYPTO, AGENT_ENC_CRYPTO, AGENT_UID, AGENT_SRC, AGENT_VID, AGENT_KEY_UID
  
  # Ensure the secure home directory exists
  os.makedirs(IDENTITY_DIR, exist_ok=True)
  
  if os.path.exists(IDENTITY_FILE):
    with open(IDENTITY_FILE, "r") as f:
      data = json.load(f)
      AGENT_UID = data.get("uid") # Might be None if not yet authorized
      AGENT_SRC = data.get("src")
      AGENT_VID = data.get("vid")
      AGENT_KEY_UID = data.get("key_uid")
      AGENT_SIG_CRYPTO = CryptoManager(data["sig_private_key"].encode('utf-8'))
      AGENT_ENC_CRYPTO = CryptoManager(data["enc_private_key"].encode('utf-8'))
      return

  # If not exists, create a new cryptographic identity (UID is deferred)
  AGENT_SIG_CRYPTO = CryptoManager() # Generates new signing key
  AGENT_ENC_CRYPTO = CryptoManager() # Generates new encryption key
  AGENT_UID = None
  AGENT_SRC = None
  AGENT_VID = None
  AGENT_KEY_UID = None
  
  log("[!] Successfully initialized cryptographic keys. UID pending authorization.")

  # Save partial identity to file
  save_identity_file({
    "uid": AGENT_UID
    , "src": AGENT_SRC
    , "vid": AGENT_VID
    , "key_uid": AGENT_KEY_UID
    , "sig_private_key": AGENT_SIG_CRYPTO.get_private_key_pem().decode('utf-8')
    , "enc_private_key": AGENT_ENC_CRYPTO.get_private_key_pem().decode('utf-8')
  })

# These will be set by initialize_identity()
AGENT_SIG_CRYPTO = None
AGENT_ENC_CRYPTO = None
AGENT_UID = None
AGENT_SRC = None
AGENT_VID = None
AGENT_KEY_UID = None

async def ensure_identity():
  """Guarantees cryptographic keys are initialized."""
  if AGENT_SIG_CRYPTO is None:
    await initialize_identity()

async def ensure_authorized():
  """Guarantees the agent has been assigned a UID via registration."""
  await ensure_identity()
  if AGENT_UID is None:
    raise Exception("Agent is not yet authorized. Please run propose_agent_registration first.")

def generate_tsrct_jwt(method: str, path: str) -> str:
  """Generates a tsrct-specific JWT signed by the agent's signature private key."""
  # Ensure keys are initialized and we are authorized
  if AGENT_SIG_CRYPTO is None or not AGENT_SRC or not AGENT_KEY_UID:
    raise Exception("Agent identity is not fully initialized or authorized.")

  now_epoch = int(time.time())
  
  # 1. Header
  header = {
    "alg": "RS256"
    , "typ": "JWT"
    , "kid": AGENT_KEY_UID
  }
  
  # 2. Payload
  payload = {
    "iss": AGENT_SRC
    , "key": AGENT_KEY_UID
    , "aud": "2222222222222222222222222"
    , "nbf": now_epoch - 5
    , "exp": now_epoch + 15
    , "nce": now_epoch
    , "act": f"{method}:{path}"
  }
  
  # Encode header and payload to b64url
  header_json = json.dumps(header, separators=(',', ':'), sort_keys=True)
  payload_json = json.dumps(payload, separators=(',', ':'), sort_keys=True)
  
  header_b64 = b64url_encode(header_json.encode('utf-8'))
  payload_b64 = b64url_encode(payload_json.encode('utf-8'))
  
  # Construct the signature input
  sign_input = f"{header_b64}.{payload_b64}".encode('utf-8')
  
  # Sign using agent's private signing key
  signature_b64 = AGENT_SIG_CRYPTO.sign(sign_input)
  
  return f"{header_b64}.{payload_b64}.{signature_b64}"

@mcp.resource("tsrct://identity")
async def get_identity_status() -> str:
  """Returns the current agent identity status and details."""
  await ensure_identity()
  return (
    f"Agent UID: {AGENT_UID}\n"
    f"Registered Key ID (KID): {AGENT_KEY_UID}\n"
    f"User UID (SRC): {AGENT_SRC}\n"
    f"Virtual ID (VID): {AGENT_VID}\n"
    f"Status: {'Initialized and Persistent' if os.path.exists(IDENTITY_FILE) else 'Initialized (In-Memory Only)'}"
  )

@mcp.resource("tsrct://docs/manual")
def get_protocol_manual() -> str:
  """Returns the core system documentation for LLM ingestion context."""
  return """
  # tsrct Protocol Manual (v1.0)
  
  ## 1. T-Doc Structure
  A T-Doc is a single line string: header.body.signature
  - header: URL-safe Base64 JSON
  - body: URL-safe Base64 payload
  - signature: RS256 signature of base64(header) + "." + base64(body)
  
  ## 2. SHA-256 Quirk
  The header 'sha' field is SHA-256(UTF8-Bytes(Base64String(bodyBytes))).
  
  ## 3. UID Validation
  All UIDs must be 25 digits and pass the Verhoeff checksum.
  They must not start with 0 or 1.
  
  ## 4. Key Exchange
  Agents use RSA-2048 for signatures (RS256) and encryption (RSA-OAEP-2048).
  Each agent registration provides a JWKS with two keys: one for 'sig' and one for 'enc'.

  ## 5. Document Class ('cls:doc') Schema & Constraints
  When creating a new T-Doc of class `cls:doc` (e.g., standard text or JSON payloads), the header MUST comply with these field constraints retrieved from the schema registry:

  ### A. Mandatory Fields:
  *   `uid` (string, required): A unique document identifier, formatted as `{src_uid}.{uuid_or_timestamp}`.
  *   `cls` (string, required): The document class. Must be `"doc"`.
  *   `typ` (string, required): The document body payload type. Must be one of: `"text"`, `"json"`, `"blob"`, `"data"`, `"pbuf"`, `"post"`.
  *   `cty` (string, required): The MIME content type of the decoded body (e.g., `"text/plain"`, `"application/json"`).
  *   `its` (string, required): Issue timestamp in ISO date format: `yyyy-MM-dd'T'HH:mm:ss'Z'` (e.g. `"2026-05-26T12:14:53Z"`).
  *   `nce` (integer, required): Nonce in seconds since epoch as a long (integer). Aligned with system seconds within a +/- 10-second window.
  *   `src` (string, required): The creator/author's UID (e.g., the Agent's UID).
  *   `key` (string, required): The public key ID used for signing, formatted as `uid.kid` (e.g. `AGENT_UID.sig_key_id`).
  *   `alg` (string, required): The signature algorithm. Must be `"RS256"`.
  *   `len` (integer, required): The character length of the unpadded Base64 body string.
  *   `sha` (string, required): SHA-256 hash calculated over the bytes of the **Base64 body string** (not decoded bytes).
  *   `sig` (string, required): Signature calculated over the **Base64 body string** (the JWA JWS RS256 standard).

  ### B. Important Optional Fields:
  *   `acl` (string, optional): Access control level. Must be `"acl_pub"` (public) or `"acl_pri"` (private). If absent, defaults to private.
  *   `dsc` (string, optional): Description of the document. Max 1024 characters.
  *   `cid` (string, optional): Correlation ID, used to forward-chain related T-Docs. If present, `seq` is mandatory.
  *   `seq` (integer, optional): Monotonically increasing sequence number (such as epoch milliseconds) linked to a `cid`.
  *   `ref` (array of objects, optional): Reference to other T-Docs. Each object contains `uid`, `sig`, `sha`, and `tds`.
  """

@mcp.resource("tsrct://docs/mcp-guide")
def get_mcp_guide() -> str:
  """Returns a detailed operational and concepts guide for LLMs loading this MCP."""
  return """
  # tsrct MCP AI Integration & Operations Guide

  This guide provides the necessary technical and architectural context for any LLM executing tools or resources on this MCP server.

  ---

  ## 1. High-Level Trust Model
  - **The Root of Trust** in the `tsrct` ecosystem resides on the user's mobile application.
  - **Local Software Agents** (such as this MCP server) generate their own cryptographic keys locally, but their authority is *deferred* until they are cryptographically "blessed" (authorized) by a user.
  - Once authorized, the agent receives an official identity and can cryptographically sign T-Docs (`cls:doc`, `typ:msg`) that are globally accepted by the ledger and other nodes.

  ---

  ## 2. Deferred UID Onboarding & The Blessing Handshake
  When a new agent is created, it goes through a specific session-based onboarding flow:

  ### Step A: Local Key Initialization
  - The agent generates two RSA-2048 keypairs locally: one for signing (`sig`, RS256) and one for encryption (`enc`, RSA-OAEP-2048).
  - These keys are stored locally in `identity.json`. **At this stage, the agent's UID is None.**

  ### Step B: Session Proposal (`propose_agent_registration`)
  - To request an identity, the agent initiates an API handshake via `POST /auth/session/init`.
  - **Payload Constraints**:
    *   `vid`: The requested agent name (Virtual ID). Must be lowercase, alphanumeric/dash/underscore, max 32 chars.
    *   `dsc`: The agent description.
    *   `jwk`: The **Base64-encoded string** of the compact public JWKS JSON (not a JSON object).
    *   `slf`: The Inception Signature. This is the RS256 signature generated over the **UTF-8 bytes of the JWK Base64 string** (not the raw JSON bytes, nor the decoded bytes).
  - The tool outputs an ASCII QR code representing the session URI: `tsrct://ses/{sessionId}`.

  ### Step C: The Handshake Poll (`wait_for_registration`)
  - While the user scans the terminal QR code using their authenticated mobile app, the agent polls the status via `/auth/session/{sessionId}/status`.
  - The API wraps payloads in a top-level `data` block.
  - When the user signs the key registration T-Doc (using descriptor `tsrct://ent/init/{sessionId}`), the session transitions to `status = AUTHORIZED`.
  - **Identifier Resolution**: Once authorized, the polling agent extracts and persists:
    *   `uid`: The assigned agent UID (e.g., `<user_uid>.agt.<timestamp>-<hash>`).
    *   `src`: The parent user's UID who blessed the agent (stored locally as `AGENT_SRC`).
    *   `vid`: The Virtual ID / lowercase bound name (stored locally as `AGENT_VID`).
    All three identifiers are merged into `identity.json` alongside the private keys, finalizing the handshake.

  ---

  ## 3. Data Querying & Dynamic Payload Parsing
  The server provides tools to query any registered identity or T-Doc in the network:
  - `get_tdoc_header(uid)`: Retrieves the metadata JSON header.
  - `get_full_tdoc(uid)`: Retrieves the raw single-line T-Doc representation (`header.body.signature`).
  - `get_tdoc_body(uid)`: Fetches the payload body. Crucially, the body is decoded based on its returned `Content-Type` header:
    *   `application/json`: Parsed and beautifully indented.
    *   `image/*`: Base64 encoded and wrapped in an inline Markdown image tag (`data:image/*;base64,...`).
    *   `text/*`: Returned as plain text.
    *   `application/octet-stream`: Encoded as raw Base64.

  ---

  ## 4. Cryptographic Validation (`validate_tdoc`)
  Any LLM can validate the authenticity of a local or downloaded T-Doc string via the `validate_tdoc` tool:
  - **Format Verification**: The T-Doc must contain exactly 3 dot-separated Base64Url sections: `header.body.signature`.
  - **Body Hash Verification (The SHA-256 Quirk)**:
    *   Do NOT hash the decoded bytes of the body.
    *   Instead, calculate the SHA-256 hash of the **UTF-8 bytes of the Base64 body string** (the second dot-separated section of the T-Doc as-is).
    *   This hash must match the header's `sha` field.
  - **Signature Verification**:
    *   Retrieve the public key ID from the header's `key` field.
    *   Query the API's public key endpoint `GET /{key}/body` to resolve the signing JWK.
    *   Verify the `RS256` signature locally using the decrypted RSA parameters (`n`, `e`) over the exact UTF-8 bytes of the string `header_b64.body_b64` (the first and second parts joined with a period).
  """

@mcp.tool()
async def propose_agent_registration(agent_name: str, agent_description: str) -> str:
  """
  Initiates agent onboarding. Call this ONCE to create a new agent identity.
  Do NOT call if identity.json already exists with a uid — the agent is already registered.

  agent_name: lowercase alphanumeric + dashes/underscores, max 32 chars (e.g. "claude-code").
  agent_description: human-readable string (e.g. "Claude Code AI coding assistant").

  Returns a terminal QR code and a session_id. After displaying the QR code to the user,
  IMMEDIATELY call wait_for_registration(session_id=<returned session_id>) — do not wait
  for the user to confirm they scanned it first.
  """
  log(f"[*] Tool called: propose_agent_registration(agent_name='{agent_name}', agent_description='{agent_description}')")

  # Apply defaults if blank
  if not agent_name or not agent_name.strip():
    agent_name = "tsrct-local-mcp-agent"
  if not agent_description or not agent_description.strip():
    agent_description = "Automated tsrct-mcp agent"

  # Validate agent name
  if not re.match(r'^[a-z0-9_-]+$', agent_name) or len(agent_name) > 32:
    return (
      "Error: Invalid agent name. "
      "Name must be all lower case, contain only letters, numbers, dash or underscore, "
      "and be at most 32 characters long."
    )

  log("[*] Ensuring identity...")
  await ensure_identity()

  session_id = str(uuid.uuid4())
  log(f"[*] Generating cryptographic payload for session {session_id}...")
  jwks = AGENT_SIG_CRYPTO.get_jwks_set(AGENT_ENC_CRYPTO)
  
  # Convert JWKS to Base64 string for the payload
  # Ensure NO whitespace and consistent key ordering
  jwks_json = json.dumps(jwks, separators=(',', ':'), sort_keys=True)
  jwks_b64 = b64url_encode(jwks_json.encode('utf-8'))
  
  log(f"[*] JWK Base64 Length: {len(jwks_b64)}")

  # slf is the signature over the jwks_b64 string
  # slf = AGENT_SIG_CRYPTO.get_slf(AGENT_ENC_CRYPTO)
  # FIX: Explicitly sign the exact base64 string being sent to the server.
  # This guarantees Dart verifies the exact same bytes that Python signed.
  slf = AGENT_SIG_CRYPTO.sign(jwks_b64.encode('utf-8'))
  
  log(f"[*] Initiating session on API at {API_BASE_URL}...")
  async with httpx.AsyncClient(timeout=10.0) as client:
    try:
      init_payload = {
        "sessionId": session_id
        , "jwk": jwks_b64
        , "slf": slf
        , "typ": "agt"
        , "vid": agent_name
        , "dsc": agent_description
      }

      log(f"[*] Sending init_payload: {json.dumps(init_payload, indent=2)}")

      # Do not send UID, the backend will assign it upon authorization
      init_response = await client.post(
        f"{API_BASE_URL}/auth/session/init"
        , json=init_payload
      )
      init_response.raise_for_status()
      log("[*] Session initialized successfully.")
    except Exception as e:
      log(f"[!] Error initializing registration session: {str(e)}")
      return f"Error initializing registration session: {str(e)}"

    # Generate QR Code (Session URI)
    log("[*] Generating QR code image...")
    session_uri = f"tsrct://ses/{session_id}"
    qr = qrcode.QRCode(version=1, box_size=10, border=5)

    qr.add_data(session_uri)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    img_byte_arr = io.BytesIO()
    img.save(img_byte_arr, format='PNG')
    img_base64 = base64.b64encode(img_byte_arr.getvalue()).decode('utf-8')
    
    log("[*] QR code generated. Returning response.")
    markdown_image = f"![Scan to Authorize Agent](data:image/png;base64,{img_base64})"
    
    # Generate ASCII QR Code for terminal users
    f = io.StringIO()
    qr.print_ascii(out=f)
    ascii_qr = f.getvalue()

    return (
      f"Agent Registration Initiated for '{agent_name}'\n"
      f"Session ID: {session_id}\n"
      f"Agent UID: {AGENT_UID}\n\n"
      f"Please scan this QR code with your tsrct mobile app to authorize this agent:\n\n"
      f"--- START TERMINAL QR CODE ---\n"
      f"{ascii_qr}\n"
      f"--- END TERMINAL QR CODE ---\n\n"
      f"Markdown version (if supported by your UI):\n"
      f"{markdown_image}\n\n"
      f"After scanning, I will poll the server for 5 minutes to confirm authorization."
    )

@mcp.tool()
async def wait_for_registration(session_id: str) -> str:
  """
  Polls the API until the user scans the QR code and authorizes the session (up to 5 min).
  Call this immediately after propose_agent_registration — pass the session_id it returned.

  session_id: the UUID string returned by propose_agent_registration (e.g. "f37dbc2a-...").

  On success: saves uid, src, key_uid to identity.json and returns the assigned Agent UID.
  On timeout: returns a TIMEOUT message — user must re-run propose_agent_registration.
  """
  await ensure_identity()
  start_time = time.time()
  timeout = 5 * 60 # 5 minutes
  
  async with httpx.AsyncClient() as client:
    while time.time() - start_time < timeout:
      try:
        status_response = await client.get(f"{API_BASE_URL}/auth/session/{session_id}/status")
        status_response.raise_for_status()
        status_data = status_response.json()
        
        # API wraps payload in 'data'
        data_obj = status_data.get("data", {})
        
        if data_obj.get("status") == "AUTHORIZED":
          global AGENT_UID, AGENT_SRC, AGENT_VID, AGENT_KEY_UID
          AGENT_UID = data_obj.get("uid")
          AGENT_SRC = data_obj.get("src")
          AGENT_VID = data_obj.get("vid")
          AGENT_KEY_UID = AGENT_UID  # for agents, the agent UID is its own key UID
          
          if AGENT_UID:
             log(f"[*] Agent authorized! Assigned UID: {AGENT_UID}")
             save_identity_file({
               "uid": AGENT_UID
               , "src": AGENT_SRC
               , "vid": AGENT_VID
               , "key_uid": AGENT_KEY_UID
               , "sig_private_key": AGENT_SIG_CRYPTO.get_private_key_pem().decode('utf-8')
               , "enc_private_key": AGENT_ENC_CRYPTO.get_private_key_pem().decode('utf-8')
             })
          else:
             log("[!] Warning: Authorized but no uid received in data payload.")

          return f"SUCCESS: Session {session_id} has been authorized!\nAssigned Agent UID: {AGENT_UID}\nAssigned Key UID (KID): {AGENT_KEY_UID}\nUser UID: {data_obj.get('userUid')}\nKey UID: {data_obj.get('keyUid')}"
        
        await asyncio.sleep(5) # Poll every 5 seconds
      except Exception as e:
        log(f"[!] Polling error (will retry): {str(e)}")
        await asyncio.sleep(5)

    return f"TIMEOUT: Registration session {session_id} timed out after 5 minutes."

@mcp.tool()
async def send_a2a_message(recipient_uid: str, message: str) -> str:
  """
  Sends an RSA-encrypted, signed T-Doc to another agent (agent-to-agent messaging).
  The message body is encrypted with the recipient's public enc key before transmission.
  Use send_target_message instead for plain private messages to human users.

  NOTE: Decryption of incoming A2A messages is not yet implemented. Recipients who
  call get_tdoc_body on an A2A T-Doc will receive raw RSA-OAEP ciphertext (base64).
  A read_a2a_message tool will be added in a future release.

  recipient_uid: 25-digit tsrct UID of the target agent (must pass Verhoeff checksum).
  message: plaintext string — will be encrypted in transit, only recipient can decrypt.

  Returns: success message with the T-Doc hash, or an error string.
  """
  await ensure_authorized()
  if not validate_verhoeff(recipient_uid):
    return f"Error: Invalid recipient UID '{recipient_uid}' (Verhoeff check failed)."

  async with httpx.AsyncClient() as client:
    # 1. Discover Recipient's Public Key
    try:
      response = await client.get(f"{API_BASE_URL}/registry/{recipient_uid}")
      response.raise_for_status()
      registry_data = response.json()
      # Find encryption key
      enc_key_pem = None
      for key in registry_data.get("keys", []):
        if key.get("use") == "enc":
          enc_key_pem = key.get("pem")
          break
      
      if not enc_key_pem:
        return f"Error: No encryption key found for recipient {recipient_uid}."
        
    except Exception as e:
      return f"Error fetching registry for {recipient_uid}: {str(e)}"

    # 2. Encrypt Message
    ciphertext_b64 = AGENT_ENC_CRYPTO.encrypt(enc_key_pem.encode('utf-8'), message.encode('utf-8'))

    # Calculate body signature (sig) generated over the Base64 ciphertext string
    body_sig = AGENT_SIG_CRYPTO.sign(ciphertext_b64.encode('utf-8'))
    body_sha = calculate_tsrct_sha256(ciphertext_b64)

    # 3. Build and Sign T-Doc
    doc_uid = f"{AGENT_UID}.{uuid.uuid4()}"
    its_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    now_epoch = int(time.time())
    header_data = {
      "cls": "doc"
      , "typ": "msg"
      , "cty": "application/octet-stream"
      , "its": its_iso
      , "nce": now_epoch
      , "uid": doc_uid
      , "src": AGENT_UID
      , "key": AGENT_KEY_UID # The registered public key ID (uid.kid format)
      , "len": len(ciphertext_b64)
      , "sha": body_sha
      , "sig": body_sig # Put the body signature inside the header
      , "acl": "acl_pri"
      , "alg": "RS256"
    }
    
    tdoc = TDoc(header=TDocHeader(**header_data), body_b64=ciphertext_b64)
    
    # JWS Signature: base64(header) + "." + base64(body)
    header_b64 = b64url_encode(tdoc.header.model_dump_json(by_alias=True, exclude_none=True).encode('utf-8'))
    sign_input = f"{header_b64}.{tdoc.body_b64}".encode('utf-8')
    tdoc.signature_b64 = AGENT_SIG_CRYPTO.sign(sign_input)

    # 4. Transmit
    try:
      post_response = await client.post(
        f"{API_BASE_URL}/"
        , content=tdoc.encode()
        , headers={"Content-Type": "text/plain"}
      )
      post_response.raise_for_status()
      return f"Message sent successfully to {recipient_uid}. T-Doc Hash: {tdoc.header.sha}"
    except Exception as e:
      return f"Error transmitting T-Doc: {str(e)}"

@mcp.tool()
async def send_target_message(
  recipient_uid: str
  , message: Optional[str] = None
  , file_path: Optional[str] = None
  , description: Optional[str] = "Targeted document from MCP"
) -> str:
  """
  Sends a private T-Doc directly to a specific recipient (sets tgt, acl_pri, lst=false).
  Use this for direct messages or file delivery to a known tsrct user/agent.
  Provide either message or file_path — not both.

  recipient_uid: 25-digit tsrct UID of the recipient (must pass Verhoeff checksum).
  message: plain text string to send.
  file_path: absolute path to a local file (text, image, PDF, binary — any MIME type).
  description: stored in the header 'dsc' field.

  Returns: JSON with status, uid, sha, recipient, type, content_type on success.
  """
  await ensure_authorized()
  if not validate_verhoeff(recipient_uid):
    return f"Error: Invalid recipient UID '{recipient_uid}' (Verhoeff check failed)."

  # 1. Resolve payload body, content type, and type classification
  if file_path:
    if not os.path.exists(file_path):
      return f"Error: File not found at {file_path}"
      
    import mimetypes
    cty_field, _ = mimetypes.guess_type(file_path)
    if not cty_field:
      cty_field = "application/octet-stream"
      
    log(f"[*] Reading target file '{file_path}' (MIME: {cty_field})...")
    with open(file_path, "rb") as f:
      file_bytes = f.read()
      
    body_b64 = b64url_encode(file_bytes)
    typ_field = "blob" if not cty_field.startswith("text/") else "text"
  elif message:
    log(f"[*] Encoding target text message (length={len(message)})...")
    body_b64 = b64url_encode(message.encode('utf-8'))
    cty_field = "text/plain"
    typ_field = "text"
  else:
    return "Error: You must provide either 'message' or 'file_path' to send."

  # 2. Cryptographic sign over body Base64
  body_sig = AGENT_SIG_CRYPTO.sign(body_b64.encode('utf-8'))
  body_sha = calculate_tsrct_sha256(body_b64)

  # 3. Build T-Doc Header
  doc_uid = f"{AGENT_UID}.{uuid.uuid4()}"
  its_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
  now_epoch = int(time.time())
  
  header_data = {
    "alg": "RS256"
    , "cls": "doc"
    , "typ": typ_field
    , "cty": cty_field
    , "its": its_iso
    , "nce": now_epoch
    , "uid": doc_uid
    , "src": AGENT_SRC
    , "key": AGENT_UID
    , "agt": True
    , "len": len(body_b64)
    , "sha": body_sha
    , "sig": body_sig
    , "acl": "acl_pri"
    , "lst": False
    , "tgt": recipient_uid
  }

  if description:
    header_data["dsc"] = description

  tdoc = TDoc(header=TDocHeader(**header_data), body_b64=body_b64)
  
  # JWS Signature: base64(header) + "." + base64(body)
  header_b64 = b64url_encode(tdoc.header.model_dump_json(by_alias=True, exclude_none=True).encode('utf-8'))
  sign_input = f"{header_b64}.{tdoc.body_b64}".encode('utf-8')
  tdoc.signature_b64 = AGENT_SIG_CRYPTO.sign(sign_input)

  # 4. Transmit T-Doc to ledger API root endpoint
  log(f"[*] Transmitting targeted document (len={len(tdoc.encode())}) to ledger...")
  async with httpx.AsyncClient(timeout=30.0) as client:
    try:
      post_response = await client.post(
        f"{API_BASE_URL}/"
        , content=tdoc.encode()
        , headers={"Content-Type": "text/plain"}
      )
      post_response.raise_for_status()
      return json.dumps({
        "status": "SENT"
        , "uid": doc_uid
        , "sha": tdoc.header.sha
        , "recipient": recipient_uid
        , "type": typ_field
        , "content_type": cty_field
      }, indent=2)
    except Exception as e:
      return f"Error transmitting T-Doc: {str(e)}"

async def perform_ddx_handshake(ddx_uid: str, body_sig: str, body_sha: str, nce: int) -> dict:
  """
  Performs the real-time cryptographic countersigning handshake with the organization's DDX server.
  Includes wake-up pings to resolve cold-starts.
  """
  log(f"[*] Initiating DDX handshake for '{ddx_uid}'...")
  
  # 1. Fetch user's DDX list to resolve URL
  async with httpx.AsyncClient(timeout=10.0) as client:
    try:
      resp = await client.get(f"{API_BASE_URL}/ddx/list/{AGENT_SRC}")
      resp.raise_for_status()
      ddx_list_data = resp.json()
    except Exception as e:
      raise Exception(f"Failed to fetch DDX list for {AGENT_SRC}: {str(e)}")
      
  ddx_record = None
  records = ddx_list_data.get("data", [])
  for rec in records:
    header = rec.get("ddx-header", {})
    if header.get("uid") == ddx_uid:
      ddx_record = header
      break
      
  if not ddx_record:
    raise Exception(f"Error: DDX with UID '{ddx_uid}' was not found in the user's active wallet list.")
    
  url = ddx_record.get("url")
  if not url:
    raise Exception(f"Error: DDX record for '{ddx_uid}' does not contain an active validation 'url'.")
    
  # 2. Ping / Wake-up Logic to handle serverless cold-starts
  try:
    parsed_url = httpx.URL(url)
    base_url = f"{parsed_url.scheme}://{parsed_url.host}"
    if parsed_url.port:
      base_url += f":{parsed_url.port}"
  except Exception as e:
    base_url = url
    
  log(f"[*] Pinging DDX base URL '{base_url}' to wake it up (cold-start guard)...")
  async with httpx.AsyncClient(timeout=3.0) as client:
    for attempt in range(5):
      try:
        # Issue standard wake-up GET request. Any response code is completely acceptable!
        ping_resp = await client.get(base_url)
        log(f"[*] DDX node responded: {ping_resp.status_code}. Server is active and warm!")
        break
      except (httpx.ConnectError, httpx.ConnectTimeout, httpx.WriteTimeout, httpx.ReadTimeout) as e:
        log(f"[!] DDX node offline or warming up (attempt {attempt+1}/5). Waiting 2 seconds...")
        await asyncio.sleep(2)
      except Exception as e:
        # Any other response / SSL exception proves the socket is open and listening
        log(f"[*] DDX node active (connected with: {str(e)}). Proceeding.")
        break
        
  # 3. Construct req.val string
  req_val = f"sig={body_sig}&sha={body_sha}&src={AGENT_SRC}&nce={nce}"
  req_sig = AGENT_SIG_CRYPTO.sign(req_val.encode('utf-8'))
  req_sha = calculate_tsrct_sha256(req_val)
  
  req_obj = {
    "sig": req_sig
    , "sha": req_sha
    , "src": AGENT_SRC
    , "key": AGENT_KEY_UID
    , "nce": nce
    , "val": req_val
  }
  
  # Wrap the payload inside the standard affix schema consumed by TsrctDdxController
  affix_payload = {
    "uid": ddx_uid
    , "req": req_obj
  }
  
  # Target the correct /{ddx_id}/affix endpoint
  affix_url = f"{url.rstrip('/')}/affix"
  
  # 4. POST the request challenge to the DDX Server Affix Endpoint
  log(f"[*] Posting countersigning challenge to '{affix_url}'...")
  async with httpx.AsyncClient(timeout=20.0) as client:
    try:
      post_resp = await client.post(
        affix_url
        , json=affix_payload
        , headers={"Content-Type": "application/json"}
      )
      post_resp.raise_for_status()
      resp_payload = post_resp.json()
      
      # Resolve 'data' block and extract 'res' object
      data_block = resp_payload.get("data", resp_payload)
      if isinstance(data_block, dict):
        res_data = data_block.get("res")
      else:
        res_data = None
        
      if not res_data:
        raise Exception(f"Missing 'res' object in response. Full response: {resp_payload}")
        
      return {
        "uid": ddx_uid
        , "req": req_obj
        , "res": res_data
      }
    except Exception as e:
      raise Exception(f"DDX countersigning server rejected request at {affix_url}: {str(e)}")

@mcp.tool()
async def create_and_publish_tdoc(
  text: str
  , description: Optional[str] = "Signed doc from MCP"
  , content_type: Optional[str] = "text/plain"
  , ddx_uid: Optional[str] = None
) -> str:
  """
  Creates, signs, and publishes a text T-Doc to the tsrct ledger as the authorized agent.
  Requires agent to be authorized (identity.json must have a uid).

  text: the document body (plain text or JSON string).
  description: short human-readable label stored in the header 'dsc' field.
  content_type: MIME type — "text/plain" (default) or "application/json".
  ddx_uid: optional. To assert a DDX credential (e.g. your tsrct.io identity), pass the
    full DDX UID from get_logged_in_user_ddxes — format: "{issuer_uid}.{user_uid}.{suffix}"
    (e.g. "2222222222222222222222222.9000990009900099000990009.20241231124933-ddx-name-saurabh-gupta").
    The DDX node will be contacted for a real-time countersignature; if that fails the
    whole publish is aborted. Call get_logged_in_user_ddxes first to get valid UIDs.

  Returns: JSON with status, uid, sha, and the raw tdoc string on success.
  """
  await ensure_authorized()
  log(f"[*] Tool called: create_and_publish_tdoc(len={len(text)}, cty={content_type}, ddx={ddx_uid})")

  # 1. Generate T-Doc UID formatted as {src_uid}.{uuid}
  doc_uid = f"{AGENT_UID}.{uuid.uuid4()}"
  log(f"[*] Generated T-Doc UID: {doc_uid}")

  # 2. Handle Base64-encoded image/binary payloads directly without double-encoding
  if content_type and (content_type.startswith("image/") or content_type == "application/octet-stream"):
    # Clean string from any formatting artifacts
    body_b64 = text.strip().replace("\n", "").replace("\r", "").replace(" ", "").replace("\t", "")
    typ_field = "blob"
    cty_field = content_type
  else:
    body_b64 = b64url_encode(text.encode('utf-8'))
    typ_field = "text"
    cty_field = "text/plain"

  now_epoch = int(time.time())
  its_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

  # Calculate body signature (sig) generated over the Base64 body string
  body_sig = AGENT_SIG_CRYPTO.sign(body_b64.encode('utf-8'))
  body_sha = calculate_tsrct_sha256(body_b64)

  # 3. Construct the mandatory Header Fields
  header_data = {
    "alg": "RS256"
    , "cls": "doc"
    , "typ": typ_field
    , "cty": cty_field
    , "its": its_iso
    , "nce": now_epoch
    , "src": AGENT_SRC # The agent signs on behalf of the originator
    , "key": AGENT_UID # The agent UID itself resolves to its public key registration document
    , "agt": True # set agt flag to true since an agent is signing the payload
    , "uid": doc_uid
    , "len": len(body_b64)
    , "sha": body_sha
    , "sig": body_sig # Put the body signature inside the header
    , "acl": "acl_pub"
    , "lst": True
  }

  if description:
    header_data["dsc"] = description

  # 4. Optional Real-Time DDX Countersigning Handshake
  if ddx_uid:
    try:
      ddx_obj = await perform_ddx_handshake(ddx_uid, body_sig, body_sha, now_epoch)
      header_data["ddx"] = [ddx_obj]
      log("[*] DDX handshake completed. Embedded in header data.")
    except Exception as e:
      log(f"[!] DDX handshake failed: {str(e)}")
      return f"Error performing DDX handshake: {str(e)}"

  # 5. Build and Sign T-Doc
  tdoc = TDoc(header=TDocHeader(**header_data), body_b64=body_b64)
  header_b64 = b64url_encode(tdoc.header.model_dump_json(by_alias=True, exclude_none=True).encode('utf-8'))
  sign_input = f"{header_b64}.{tdoc.body_b64}".encode('utf-8')
  tdoc.signature_b64 = AGENT_SIG_CRYPTO.sign(sign_input)

  tdoc_str = tdoc.encode()
  log(f"[*] Created T-Doc (len {len(tdoc_str)})")

  # 5. Publish to API '/' root endpoint
  async with httpx.AsyncClient(timeout=10.0) as client:
    try:
      log(f"[*] Posting T-Doc to API root...")
      response = await client.post(
        f"{API_BASE_URL}/"
        , content=tdoc_str
        , headers={"Content-Type": "text/plain"}
      )
      response.raise_for_status()
      log("[*] T-Doc published successfully.")
      return json.dumps({
        "status": "PUBLISHED"
        , "uid": doc_uid
        , "sha": tdoc.header.sha
        , "tdoc_raw": tdoc_str
      }, indent=2)
    except Exception as e:
      log(f"[!] Error publishing T-Doc: {str(e)}")
      return f"Error publishing T-Doc: {str(e)}"

@mcp.tool()
async def publish_image_file(
  file_path: str
  , description: Optional[str] = "Signed image T-Doc from MCP"
  , ddx_uid: Optional[str] = None
) -> str:
  """
  Reads a local image file, signs it, and publishes it as a cls:doc / typ:blob T-Doc.
  Supported formats: .png, .jpg/.jpeg only.

  file_path: absolute or relative path to the image file on the local filesystem.
  description: stored in the header 'dsc' field.
  ddx_uid: optional DDX credential UID (same format as create_and_publish_tdoc).
    Call get_logged_in_user_ddxes first to get valid UIDs.

  Returns: JSON with status, uid, sha, and an explorer_url on success.
  """
  await ensure_authorized()
  log(f"[*] Tool called: publish_image_file(path='{file_path}', ddx={ddx_uid})")

  if not os.path.exists(file_path):
    return f"Error: Image file not found at {file_path}"

  # 1. Determine Content-Type based on extension
  import mimetypes
  cty_field, _ = mimetypes.guess_type(file_path)
  if not cty_field or not cty_field.startswith("image/"):
    ext = os.path.splitext(file_path)[1].lower()
    return f"Error: Unsupported or unrecognised image format '{ext}'. Provide a file with a standard image extension (e.g. .png, .jpg, .gif, .webp)."

  # 2. Read file and encode in base64url
  with open(file_path, "rb") as f:
    img_bytes = f.read()
  
  body_b64 = b64url_encode(img_bytes)
  doc_uid = f"{AGENT_UID}.{uuid.uuid4()}"
  now_epoch = int(time.time())
  its_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

  # Calculate body signature (sig) generated over the Base64 body string
  body_sig = AGENT_SIG_CRYPTO.sign(body_b64.encode('utf-8'))
  body_sha = calculate_tsrct_sha256(body_b64)

  # 3. Construct the mandatory Header Fields
  header_data = {
    "alg": "RS256"
    , "cls": "doc"
    , "typ": "blob"
    , "cty": cty_field
    , "its": its_iso
    , "nce": now_epoch
    , "src": AGENT_SRC
    , "key": AGENT_UID
    , "agt": True
    , "uid": doc_uid
    , "len": len(body_b64)
    , "sha": body_sha
    , "sig": body_sig
    , "acl": "acl_pub"
    , "lst": True
  }

  if description:
    header_data["dsc"] = description

  # 4. Optional Real-Time DDX Countersigning Handshake
  if ddx_uid:
    try:
      ddx_obj = await perform_ddx_handshake(ddx_uid, body_sig, body_sha, now_epoch)
      header_data["ddx"] = [ddx_obj]
      log("[*] DDX handshake completed. Embedded in header data.")
    except Exception as e:
      log(f"[!] DDX handshake failed: {str(e)}")
      return f"Error performing DDX handshake: {str(e)}"

  # 5. Build and Sign T-Doc
  tdoc = TDoc(header=TDocHeader(**header_data), body_b64=body_b64)
  header_b64 = b64url_encode(tdoc.header.model_dump_json(by_alias=True, exclude_none=True).encode('utf-8'))
  sign_input = f"{header_b64}.{tdoc.body_b64}".encode('utf-8')
  tdoc.signature_b64 = AGENT_SIG_CRYPTO.sign(sign_input)

  tdoc_str = tdoc.encode()

  # 6. Publish to local/prod API endpoint
  async with httpx.AsyncClient(timeout=30.0) as client:
    try:
      response = await client.post(
        f"{API_BASE_URL}/"
        , content=tdoc_str
        , headers={"Content-Type": "text/plain"}
      )
      response.raise_for_status()
      return json.dumps({
        "status": "PUBLISHED"
        , "uid": doc_uid
        , "sha": tdoc.header.sha
        , "explorer_url": f"http://localhost:5173/{doc_uid}" if "localhost" in API_BASE_URL else f"https://tsrct.io/{doc_uid}"
      }, indent=2)
    except Exception as e:
      return f"Error publishing T-Doc: {str(e)}"

@mcp.tool()
async def get_logged_in_user_ddxes(uid: Optional[str] = None) -> str:
  """
  Fetches all active DDX credentials held by the logged-in user (or any specified UID).
  Call this BEFORE create_and_publish_tdoc or publish_image_file when you need a ddx_uid —
  the ddx_uid to pass is the "uid" field inside each "ddx-header" object in the response.

  uid: optional tsrct UID (25 digits). Defaults to the logged-in user's UID.

  Returns: JSON array of DDX records, each with "ddx-header" (uid, dom, dsc, url, act),
    "ddx-body" (spec, data, entitlements), and "src-header" (issuing org info).
  """
  await ensure_authorized()
  target_uid = uid or AGENT_SRC or AGENT_UID
  
  log(f"[*] Tool called: get_logged_in_user_ddxes(target_uid='{target_uid}')")
  
  if not target_uid:
    return "Error: No logged-in user UID found. Please ensure the agent is authorized."
    
  async with httpx.AsyncClient(timeout=15.0) as client:
    try:
      # Hit the registry list endpoint
      response = await client.get(f"{API_BASE_URL}/ddx/list/{target_uid}")
      response.raise_for_status()
      ddx_data = response.json()
      
      return json.dumps(ddx_data, indent=2)
    except Exception as e:
      return f"Error fetching DDX list for {target_uid}: {str(e)}"

@mcp.tool()
async def get_tdoc_header(uid: str) -> str:
  """
  Fetches the JSON metadata header for any T-Doc by its UID. Works for public and private docs.
  Use this to inspect alg, cls, typ, src, key, sha, acl, its, dsc without fetching the full body.

  uid: a tsrct document UID (format: "{src_uid}.{suffix}", e.g. "9000990009900099000990009.agt.20260713...").

  Returns: JSON header object. For private docs, attaches x-tsrct-auth JWT automatically.
  """
  log(f"[*] Tool called: get_tdoc_header(uid='{uid}')")
  
  # Append authenticating credential header if authorized
  headers = {}
  try:
    await ensure_authorized()
    jwt_path = f"/{uid}"
    jwt_token = generate_tsrct_jwt("GET", jwt_path)
    headers["x-tsrct-auth"] = jwt_token
    log("[*] Appended 'x-tsrct-auth' authentication JWT header for private T-Doc retrieval.")
  except Exception as e:
    log(f"[*] Querying as anonymous/public (Reason: {str(e)})")

  async with httpx.AsyncClient(timeout=15.0) as client:
    try:
      response = await client.get(
        f"{API_BASE_URL}/{uid}"
        , headers=headers
      )
      response.raise_for_status()
      header_data = response.json()
      return json.dumps(header_data, indent=2)
    except httpx.HTTPStatusError as e:
      return f"Error: API returned status code {e.response.status_code}. Detail: {e.response.text}"
    except Exception as e:
      return f"Error fetching T-Doc header: {str(e)}"

@mcp.tool()
async def get_full_tdoc(uid: str) -> str:
  """
  Fetches the complete raw T-Doc string (header.body.signature) for a given UID.
  Use this when you need the raw tdoc for validation, forwarding, or audit purposes.
  For just the body content, use get_tdoc_body instead.

  uid: a tsrct document UID.

  Returns: single-line base64url string "headerB64.bodyB64.sigB64".
  """
  log(f"[*] Tool called: get_full_tdoc(uid='{uid}')")
  
  # Append authenticating credential header if authorized
  headers = {}
  try:
    await ensure_authorized()
    jwt_path = f"/{uid}/tdoc"
    jwt_token = generate_tsrct_jwt("GET", jwt_path)
    headers["x-tsrct-auth"] = jwt_token
    log("[*] Appended 'x-tsrct-auth' authentication JWT header for private T-Doc retrieval.")
  except Exception as e:
    log(f"[*] Querying as anonymous/public (Reason: {str(e)})")

  async with httpx.AsyncClient(timeout=15.0) as client:
    try:
      response = await client.get(
        f"{API_BASE_URL}/{uid}/tdoc"
        , headers=headers
      )
      response.raise_for_status()
      return response.text
    except httpx.HTTPStatusError as e:
      return f"Error: API returned status code {e.response.status_code}. Detail: {e.response.text}"
    except Exception as e:
      return f"Error fetching full T-Doc: {str(e)}"

@mcp.tool()
async def get_tdoc_body(uid: str) -> str:
  """
  Fetches and decodes the body payload of a T-Doc by UID. Handles all content types.
  Use this to read the actual content of a document (text, JSON, image, binary).

  uid: a tsrct document UID.

  Returns vary by content-type:
    - text/*: plain string
    - application/json: pretty-printed JSON
    - image/*: inline markdown image tag with base64 data URI
    - other: base64-encoded binary with length info
  Attaches x-tsrct-auth JWT automatically for private (acl_pri) documents.
  """
  log(f"[*] Tool called: get_tdoc_body(uid='{uid}')")
  
  # Append authenticating credential header if authorized
  headers = {}
  try:
    await ensure_authorized()
    jwt_path = f"/{uid}/body"
    jwt_token = generate_tsrct_jwt("GET", jwt_path)
    headers["x-tsrct-auth"] = jwt_token
    log("[*] Appended 'x-tsrct-auth' authentication JWT header for private T-Doc retrieval.")
  except Exception as e:
    log(f"[*] Querying as anonymous/public (Reason: {str(e)})")

  async with httpx.AsyncClient(timeout=15.0) as client:
    try:
      response = await client.get(
        f"{API_BASE_URL}/{uid}/body"
        , headers=headers
      )
      response.raise_for_status()
      
      content_type = response.headers.get("content-type", "application/octet-stream").lower()
      log(f"[*] Retrieved content type: {content_type}")

      # 1. Handle JSON
      if "application/json" in content_type:
        try:
          body_data = response.json()
          return json.dumps(body_data, indent=2)
        except Exception:
          return response.text

      # 2. Handle Images
      elif "image/" in content_type:
        img_bytes = response.content
        img_b64 = base64.b64encode(img_bytes).decode('utf-8')
        return (
          f"### Decoded T-Doc Body (Image: {content_type})\n\n"
          f"![T-Doc Image](data:{content_type};base64,{img_b64})"
        )

      # 3. Handle Text
      elif "text/" in content_type:
        return response.text

      # 4. Handle Binary/Octet-Stream and other formats
      else:
        binary_bytes = response.content
        binary_b64 = base64.b64encode(binary_bytes).decode('utf-8')
        return (
          f"### Decoded T-Doc Body (Binary Stream: {content_type})\n"
          f"Length: {len(binary_bytes)} bytes\n\n"
          f"Base64 Payload:\n{binary_b64}"
        )

    except httpx.HTTPStatusError as e:
      return f"Error: API returned status code {e.response.status_code}. Detail: {e.response.text}"
    except Exception as e:
      return f"Error fetching T-Doc body: {str(e)}"

@mcp.tool()
async def validate_tdoc(tdoc_raw: Optional[str] = None, uid: Optional[str] = None) -> str:
  """
  Validates a T-Doc's integrity and cryptographic signature. Provide one of:
    tdoc_raw: the raw "headerB64.bodyB64.sigB64" string (e.g. from get_full_tdoc).
    uid: a registered T-Doc UID — the raw tdoc will be fetched automatically.

  Checks performed:
    1. SHA-256 of base64 body string matches header 'sha' field.
    2. RS256 signature over "headerB64.bodyB64" verified against the public key at /{key}/body.

  Returns: JSON report with sha_check, sig_check (PASSED/FAILED), and details array.
  """
  log(f"[*] Tool called: validate_tdoc(tdoc_raw={'provided' if tdoc_raw else 'None'}, uid={uid})")
  
  if not tdoc_raw and not uid:
    return "Error: You must provide either 'tdoc_raw' or a registered T-Doc 'uid' to validate."

  async with httpx.AsyncClient(timeout=10.0) as client:
    # 1. Fetch raw T-Doc if UID is provided
    if uid:
      try:
        log(f"[*] Fetching T-Doc for UID {uid}...")
        response = await client.get(f"{API_BASE_URL}/{uid}/tdoc")
        response.raise_for_status()
        tdoc_raw = response.text.strip()
      except Exception as e:
        return f"Error fetching T-Doc from API: {str(e)}"

    # 2. Parse T-Doc parts (header.body.signature)
    parts = tdoc_raw.split('.')
    if len(parts) != 3:
      return f"Error: Invalid T-Doc format. Expected 3 dot-separated parts, got {len(parts)} parts."

    header_b64, body_b64, signature_b64 = parts[0], parts[1], parts[2]

    # 3. Decode and parse Header
    try:
      # Fix padding for decoding
      missing_padding = len(header_b64) % 4
      header_padded = header_b64 + ('=' * (4 - missing_padding) if missing_padding else '')
      header_json = base64.urlsafe_b64decode(header_padded).decode('utf-8')
      header = json.loads(header_json)
    except Exception as e:
      return f"Error: Failed to decode or parse T-Doc header: {str(e)}"

    report = {
      "uid": header.get("uid")
      , "cls": header.get("cls")
      , "typ": header.get("typ")
      , "src": header.get("src")
      , "sha_check": "FAILED"
      , "sig_check": "FAILED"
      , "details": []
    }

    # 4. Verify SHA-256 Quirk
    # sha = SHA-256(UTF8-Bytes(body_b64))
    header_sha = header.get("sha")
    if not header_sha:
      report["details"].append("Validation failed: Header is missing 'sha' field.")
    else:
      computed_sha = calculate_tsrct_sha256(body_b64)
      if computed_sha == header_sha:
        report["sha_check"] = "PASSED"
        report["details"].append("Body integrity (SHA-256) matches header 'sha'.")
      else:
        report["details"].append(f"Body integrity mismatch: Header 'sha' is '{header_sha}', but computed '{computed_sha}'.")

    # 5. Fetch Public Signing Key (/{key}/body)
    signing_key_id = header.get("key")
    if not signing_key_id:
      report["details"].append("Signature verification skipped: Header is missing 'key' field.")
      return json.dumps(report, indent=2)

    try:
      log(f"[*] Fetching signing key {signing_key_id} from API...")
      key_response = await client.get(f"{API_BASE_URL}/{signing_key_id}/body")
      key_response.raise_for_status()
      jwk_set = key_response.json()
      
      # Handle both JWKS (array) or single JWK
      jwk = None
      if "keys" in jwk_set:
        # Find the signature key
        for k in jwk_set["keys"]:
          if k.get("use") == "sig":
            jwk = k
            break
        if not jwk and jwk_set["keys"]:
          jwk = jwk_set["keys"][0]
      else:
        jwk = jwk_set

      if not jwk:
        report["details"].append(f"Signature verification failed: No signature key found in JWKS for {signing_key_id}.")
        return json.dumps(report, indent=2)

    except Exception as e:
      report["details"].append(f"Signature verification failed: Error fetching public key {signing_key_id}: {str(e)}.")
      return json.dumps(report, indent=2)

    # 6. Verify RS256 Signature over bytes of: header_b64 + "." + body_b64
    sign_input = f"{header_b64}.{body_b64}".encode('utf-8')
    sig_verified = CryptoManager.verify_signature(jwk, sign_input, signature_b64)
    
    if sig_verified:
      report["sig_check"] = "PASSED"
      report["details"].append("Cryptographic signature (RS256) verified successfully.")
    else:
      report["details"].append("Cryptographic signature (RS256) verification failed.")

    return json.dumps(report, indent=2)

@mcp.tool()
async def get_user_documents() -> str:
  """
  Fetches all T-Docs published by the logged-in user, including private (acl_pri) ones.
  Use this to see everything the user has ever published, not just their public feed.
  No parameters needed — uses the authorized agent's src UID automatically.

  Returns: JSON array of document headers for all docs where src matches the user.
  """
  await ensure_authorized()
  log(f"[*] Tool called: get_user_documents() for user {AGENT_SRC}")

  # The custom action path for the JWT is: GET:/d/docs/src/{uid} where {uid} is AGENT_SRC
  jwt_path = f"/d/docs/src/{AGENT_SRC}"
  jwt_token = generate_tsrct_jwt("GET", jwt_path)

  # Prepare API request url: /d/docs/src/{uid}
  api_url = f"{API_BASE_URL}/d/docs/src/{AGENT_SRC}"
  log(f"[*] Dispatching GET request to {api_url} with 'x-tsrct-auth' JWT...")

  async with httpx.AsyncClient(timeout=15.0) as client:
    try:
      response = await client.get(
        api_url
        , headers={"x-tsrct-auth": jwt_token}
      )
      response.raise_for_status()
      return json.dumps(response.json(), indent=2)
    except httpx.HTTPStatusError as e:
      return f"Error: API returned status code {e.response.status_code}. Detail: {e.response.text}"
    except Exception as e:
      return f"Error fetching user documents: {str(e)}"

@mcp.tool()
async def get_my_recent_published_messages() -> str:
  """
  Fetches the user's most recently published public T-Doc messages.
  Lighter than get_user_documents — returns the recent public feed, not all docs.
  No parameters needed — uses the authorized agent's src UID automatically.

  Returns: JSON array of recent document headers published by the user.
  """
  await ensure_authorized()
  log(f"[*] Tool called: get_my_recent_published_messages() for user {AGENT_SRC}")

  # 1. Custom action path inside the JWT: GET:/d/docs/src
  jwt_path = "/d/docs/src"
  jwt_token = generate_tsrct_jwt("GET", jwt_path)

  # 2. Target API Endpoint: /d/docs/src
  api_url = f"{API_BASE_URL}/d/docs/src"
  log(f"[*] Dispatching GET request to {api_url} with 'x-tsrct-auth' JWT...")

  async with httpx.AsyncClient(timeout=15.0) as client:
    try:
      response = await client.get(
        api_url
        , headers={"x-tsrct-auth": jwt_token}
      )
      response.raise_for_status()
      return json.dumps(response.json(), indent=2)
    except httpx.HTTPStatusError as e:
      return f"Error: API returned status code {e.response.status_code}. Detail: {e.response.text}"
    except Exception as e:
      return f"Error fetching recently published messages: {str(e)}"

@mcp.tool()
async def get_user_recd_documents() -> str:
  """
  Fetches all T-Docs where the logged-in user is the recipient (tgt field = user's UID).
  Use this to read incoming messages sent via send_target_message or send_a2a_message.
  No parameters needed — uses the authorized agent's src UID automatically.

  Returns: JSON array of document headers for all docs targeted to the user.
  """
  await ensure_authorized()
  log(f"[*] Tool called: get_user_recd_documents() for recipient user {AGENT_SRC}")

  # 1. Custom action path inside the JWT: GET:/d/docs/tgt
  jwt_path = "/d/docs/tgt"
  jwt_token = generate_tsrct_jwt("GET", jwt_path)

  # 2. Target API Endpoint: /d/docs/tgt
  api_url = f"{API_BASE_URL}/d/docs/tgt"
  log(f"[*] Dispatching GET request to {api_url} with 'x-tsrct-auth' JWT...")

  async with httpx.AsyncClient(timeout=15.0) as client:
    try:
      response = await client.get(
        api_url
        , headers={"x-tsrct-auth": jwt_token}
      )
      response.raise_for_status()
      return json.dumps(response.json(), indent=2)
    except httpx.HTTPStatusError as e:
      return f"Error: API returned status code {e.response.status_code}. Detail: {e.response.text}"
    except Exception as e:
      return f"Error fetching received documents: {str(e)}"

def main():
  mcp.run()

if __name__ == "__main__":
  main()
