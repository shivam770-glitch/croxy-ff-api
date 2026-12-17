import os
import io
import time
import traceback
import requests
import blackboxprotobuf
from fastapi import FastAPI
from fastapi.responses import JSONResponse, StreamingResponse
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from PIL import Image, ImageDraw, ImageFont

app = FastAPI(title="Croxy Corp Independent FF API")

# Render Environment Variables
GUEST_UID = os.getenv("GUEST_UID", "").strip()
GUEST_PASS = os.getenv("GUEST_PASS", "").strip()
JWT_TOKEN_ENV = os.getenv("JWT_TOKEN", "").strip()
OB_VERSION = os.getenv("OB_VERSION", "OB56").strip()
CLIENT_VERSION = os.getenv("CLIENT_VERSION", "1.120.1").strip()

# Garena Static AES-128-CBC Key & IV
AES_KEY = b"Yg&tc%DEuh6%Zc^8"
AES_IV = b"6fg&%#234!@*9012"

REGION_URLS = {
    "ind": "https://clientbp.freefireind.in",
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
    return encode_int(1, uid) + encode_int(2, 1)


def build_login_payload(uid: int, password: str, client_ver: str) -> bytes:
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
    if isinstance(data, bytes):
        text = data.decode("utf-8", errors="ignore")
        if "eyJ" in text:
            idx = text.find("eyJ")
            return text[idx:].split("\x00")[0].strip()
    elif isinstance(data, str) and "eyJ" in data:
        idx = data.find("eyJ")
        return data[idx:].strip()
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


def get_jwt_token(base_url: str) -> str:
    if JWT_TOKEN_ENV:
        return JWT_TOKEN_ENV.replace("Bearer ", "").strip()

    now = time.time()
    if TOKEN_CACHE["token"] and now < TOKEN_CACHE["expires_at"]:
        return TOKEN_CACHE["token"]

    if not GUEST_UID or not GUEST_PASS:
        raise ValueError("Render Environment me JWT_TOKEN set nahi hai.")

    clean_uid = "".join(filter(str.isdigit, GUEST_UID))
    if not clean_uid:
        raise ValueError(f"Invalid GUEST_UID format: {GUEST_UID}")

    payload = build_login_payload(int(clean_uid), GUEST_PASS, CLIENT_VERSION)
    headers = {
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 11; SM-G998B Build/RP1A.200720.012)",
        "X-Unity-Version": "2018.4.11f1",
        "ReleaseVersion": OB_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
    }

    res = requests.post(
        f"{base_url}/MajorLogin",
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

    raise ValueError(f"MajorLogin failed (HTTP {res.status_code}). Response len: {len(res.content)}")


def decode_str(val, default="N/A"):
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="ignore")
    return str(val) if val is not None else default


@app.get("/")
def home():
    return {
        "status": "online",
        "developer": "@croxy_corp",
        "ob_version": OB_VERSION,
        "has_jwt_token": bool(JWT_TOKEN_ENV)
    }


@app.get("/raw")
def get_raw_protobuf(uid: str, region: str = "ind", encrypt: bool = True):
    try:
        base_url = REGION_URLS.get(region.lower(), REGION_URLS["sg"])
        token = get_jwt_token(base_url)
        clean_target = "".join(filter(str.isdigit, uid))
        raw_payload = build_player_info_payload(int(clean_target))
        body_data = encrypt_aes(raw_payload) if encrypt else raw_payload

        headers = {
            "Authorization": f"Bearer {token}",
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 11; SM-G998B Build/RP1A.200720.012)",
            "X-Unity-Version": "2018.4.11f1",
            "X-GA": "v1 1",
            "ReleaseVersion": OB_VERSION,
            "Content-Type": "application/x-www-form-urlencoded",
        }

        res = requests.post(
            f"{base_url}/GetPlayerPersonalShow",
            headers=headers,
            data=body_data,
            timeout=15
        )
        if res.status_code != 200 or not res.content:
            return JSONResponse(
                status_code=502,
                content={
                    "error": f"Garena HTTP {res.status_code}",
                    "body_hex": res.content.hex(),
                    "used_url": f"{base_url}/GetPlayerPersonalShow"
                }
            )

        try:
            dec_bytes = decrypt_aes(res.content)
        except Exception:
            dec_bytes = res.content

        decoded, _ = blackboxprotobuf.decode_message(dec_bytes)

        def clean(obj):
            if isinstance(obj, bytes):
                return obj.decode("utf-8", errors="ignore")
            if isinstance(obj, dict):
                return {k: clean(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [clean(i) for i in obj]
            return obj

        return clean(decoded)
    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={"error": str(e), "trace": traceback.format_exc().splitlines()[-3:]}
        )


@app.get("/info")
def get_player_info(uid: str, region: str = "ind", encrypt: bool = True):
    raw_data = get_raw_protobuf(uid, region, encrypt)
    if isinstance(raw_data, JSONResponse):
        return raw_data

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


@app.get("/profile")
def generate_profile_card(uid: str, region: str = "ind", encrypt: bool = True):
    data = get_player_info(uid, region, encrypt)
    if isinstance(data, JSONResponse):
        return data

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
