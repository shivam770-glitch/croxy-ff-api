import os
import io
import time
import requests
import blackboxprotobuf
from fastapi import FastAPI, HTTPException
from fastapi.responses import StreamingResponse
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from PIL import Image, ImageDraw, ImageFont

app = FastAPI(title="Croxy Corp Independent FF API")

# Render Environment Variables
GUEST_UID = os.getenv("GUEST_UID", "")
GUEST_PASS = os.getenv("GUEST_PASS", "")
JWT_TOKEN_ENV = os.getenv("JWT_TOKEN", "")
OB_VERSION = os.getenv("OB_VERSION", "OB56")
CLIENT_VERSION = os.getenv("CLIENT_VERSION", "1.120.1")

# Garena Static AES-128-CBC Key & IV
AES_KEY = b"Yg&tc%DEuh6%Zc^8"
AES_IV = b"6fg&%#234!@*9012"

REGION_URLS = {
    "ind": "https://client.ind.freefiremobile.com",
    "pk": "https://clientbp.ggblueshark.com",
    "bd": "https://clientbp.ggblueshark.com",
    "sg": "https://clientbp.ggblueshark.com",
    "me": "https://clientbp.ggblueshark.com",
    "br": "https://client.us.freefiremobile.com",
    "us": "https://client.us.freefiremobile.com",
    "id": "https://clientbp.ggblueshark.com",
    "th": "https://clientbp.ggblueshark.com",
    "vn": "https://clientbp.ggblueshark.com",
    "tw": "https://clientbp.ggblueshark.com",
    "eu": "https://clientbp.ggblueshark.com",
}

TOKEN_CACHE = {"token": None, "expires_at": 0}

# --- Raw Protobuf Encoder Helpers (Bina .proto file ke) ---
def encode_varint(value: int) -> bytes:
    buf = bytearray()
    while True:
        towrite = value & 0x7F
        value >>= 7
        if value:
            buf.append(towrite | 0x80)
        else:
            buf.append(towrite)
            break
    return bytes(buf)

def encode_string(field_num: int, text: str) -> bytes:
    raw = text.encode("utf-8")
    tag = (field_num << 3) | 2
    return encode_varint(tag) + encode_varint(len(raw)) + raw

def encode_int(field_num: int, value: int) -> bytes:
    tag = (field_num << 3) | 0
    return encode_varint(tag) + encode_varint(value)

def build_player_info_payload(uid: int) -> bytes:
    # Field 1: uid (varint), Field 2: need_gallery_icons = 1
    return encode_int(1, uid) + encode_int(2, 1)

def build_login_payload(uid: int, password: str, client_ver: str) -> bytes:
    # Standard MajorLogin Protobuf fields
    return (
        encode_int(1, uid)
        + encode_string(2, password)
        + encode_string(3, client_ver)
    )

def encrypt_aes(raw_bytes: bytes) -> bytes:
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    return cipher.encrypt(pad(raw_bytes, AES.block_size))

def decrypt_aes(enc_bytes: bytes) -> bytes:
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    return unpad(cipher.decrypt(enc_bytes), AES.block_size)

def extract_jwt_from_dict(data) -> str:
    # Decoded protobuf dict me se 'eyJ...' JWT token dhoondhna
    if isinstance(data, bytes):
        text = data.decode("utf-8", errors="ignore")
        if text.startswith("eyJ"):
            return text
    elif isinstance(data, str) and data.startswith("eyJ"):
        return data
    elif isinstance(data, dict):
        for v in data.values():
            found = extract_jwt_from_dict(v)
            if found:
                return found
    elif isinstance(data, list):
        for item in data:
            found = extract_jwt_from_dict(item)
            if found:
                return found
    return ""

def get_jwt_token() -> str:
    if JWT_TOKEN_ENV:
        return JWT_TOKEN_ENV

    now = time.time()
    if TOKEN_CACHE["token"] and now < TOKEN_CACHE["expires_at"]:
        return TOKEN_CACHE["token"]

    if not GUEST_UID or not GUEST_PASS:
        raise HTTPException(
            status_code=503,
            detail="Render Environment me GUEST_UID/GUEST_PASS ya JWT_TOKEN set nahi hai."
        )

    payload = build_login_payload(int(GUEST_UID), GUEST_PASS, CLIENT_VERSION)
    headers = {
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 11; SM-G998B Build/RP1A.200720.012)",
        "X-Unity-Version": "2018.4.11f1",
        "ReleaseVersion": OB_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
    }

    res = requests.post(
        "https://clientbp.ggblueshark.com/MajorLogin",
        headers=headers,
        data=encrypt_aes(payload),
        timeout=15
    )

    if res.status_code == 200 and res.content:
        try:
            raw_dec = decrypt_aes(res.content)
        except Exception:
            raw_dec = res.content
        decoded_dict, _ = blackboxprotobuf.decode_message(raw_dec)
        token = extract_jwt_from_dict(decoded_dict)
        if token:
            TOKEN_CACHE["token"] = token
            TOKEN_CACHE["expires_at"] = now + (5 * 3600)
            return token

    raise HTTPException(status_code=503, detail="MajorLogin se JWT token nahi mila. Credentials ya OB_VERSION check karein.")

def decode_str(val, default="N/A"):
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="ignore")
    return str(val) if val is not None else default

@app.get("/")
def home():
    return {
        "status": "online",
        "developer": "@croxy_corp",
        "ob_version": OB_VERSION
    }

# Raw Debug Endpoint (Field numbers verify karne ke liye)
@app.get("/raw")
def get_raw_protobuf(uid: str, region: str = "ind"):
    base_url = REGION_URLS.get(region.lower(), REGION_URLS["sg"])
    token = get_jwt_token()
    payload = build_player_info_payload(int(uid))

    headers = {
        "Authorization": f"Bearer {token}",
        "X-Unity-Version": "2018.4.11f1",
        "X-GA": "v1 1",
        "ReleaseVersion": OB_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
    }

    res = requests.post(
        f"{base_url}/GetPlayerPersonalShow",
        headers=headers,
        data=encrypt_aes(payload),
        timeout=15
    )
    if res.status_code != 200 or not res.content:
        raise HTTPException(status_code=404, detail="Garena server se empty response aaya.")

    decoded, _ = blackboxprotobuf.decode_message(res.content)
    # Bytes ko readable string me convert karke return karna
    def clean(obj):
        if isinstance(obj, bytes):
            return obj.decode("utf-8", errors="ignore")
        if isinstance(obj, dict):
            return {k: clean(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [clean(i) for i in obj]
        return obj

    return clean(decoded)

# Main Player Info Endpoint (Discord Bot Compatible)
@app.get("/info")
def get_player_info(uid: str, region: str = "ind"):
    raw_data = get_raw_protobuf(uid, region)

    # Garena GetPlayerPersonalShowRes ke standard nested fields:
    # '1': basic_info, '2': clan_basic_info, '6': social_info, '9': credit_score_info
    basic = raw_data.get("1", {}) if isinstance(raw_data.get("1"), dict) else {}
    clan = raw_data.get("2", {}) if isinstance(raw_data.get("2"), dict) else {}
    social = raw_data.get("6", {}) if isinstance(raw_data.get("6"), dict) else {}
    credit = raw_data.get("9", {}) if isinstance(raw_data.get("9"), dict) else {}

    nickname = decode_str(basic.get("3"), "Unknown")
    level = basic.get("6", "N/A")
    exp = basic.get("7", 0)
    reg = decode_str(basic.get("5"), region.upper())
    liked = basic.get("21", 0)
    br_rank = basic.get("15", "N/A")
    cs_rank = basic.get("30", "N/A")

    clan_name = decode_str(clan.get("2"), "None")
    signature = decode_str(social.get("9"), "No Signature")
    honor_score = credit.get("1", 100)

    return {
        "developer": "@croxy_corp",
        "playerData": {
            "nickname": nickname,
            "level": level,
            "exp": exp,
            "region": reg,
            "liked": liked,
            "releaseVersion": OB_VERSION,
            "rankingPoints": br_rank,
            "csRank": cs_rank,
        },
        "creditScoreInfo": {
            "creditScore": honor_score
        },
        "socialInfo": {
            "signature": signature
        },
        "guildInfo": {
            "clanName": clan_name
        },
        "profile_card_url": f"/profile?uid={uid}&region={region.lower()}"
    }

# Custom @croxy_corp Profile Banner Generator
@app.get("/profile")
def generate_profile_card(uid: str, region: str = "ind"):
    data = get_player_info(uid, region)
    player = data["playerData"]
    guild = data["guildInfo"]

    img = Image.new("RGB", (800, 250), color=(18, 22, 33))
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, 12, 250], fill=(0, 210, 255))
    draw.rectangle([12, 0, 799, 249], outline=(0, 210, 255), width=2)

    try:
        title_font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 34)
        sub_font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 22)
        brand_font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 18)
    except Exception:
        title_font = sub_font = brand_font = ImageFont.load_default()

    draw.text((40, 35), f"{player['nickname']}", font=title_font, fill=(255, 255, 255))
    draw.text((40, 85), f"UID: {uid}   |   Region: {player['region']}", font=sub_font, fill=(180, 190, 210))
    draw.text((40, 125), f"Guild: {guild['clanName']}   |   Likes: {player['liked']}", font=sub_font, fill=(180, 190, 210))
    draw.text((40, 185), f"Level: {player['level']}", font=title_font, fill=(0, 210, 255))
    draw.text((610, 205), "@croxy_corp", font=brand_font, fill=(0, 210, 255))

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return StreamingResponse(buf, media_type="image/png")
