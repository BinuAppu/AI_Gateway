import httpx
import asyncio
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
import base64

# Configuration
GATEWAY_AUTH_URL = "http://localhost:8443/auth"
GATEWAY_PROXY_URL = "http://localhost:8443"
TARGET_URL = "https://httpbin.org" # Target service to proxy to
AGENT_ID = "appu"

# Paste the Public Key and Secret Key obtained from the Web Console registration
PUBLIC_KEY_PEM = """-----BEGIN PUBLIC KEY-----
MIIEIjANBgkqhkiG9w0BAQEFAAOCBA8AMIIECgKCBAEA3Na9ezIwgQzXB/l+/i4N
mYMG9i32frm27UobatdKnVqm3y4tEb07fSOotCFENIi3q9WOcH8JpnjznwI2GXo5
DbIxDRO9vQMtHpjQ0olcEfe15xHBpWQrx1OCyAHMEURwV+EFqjJHOdY+hepi/rat
dV0kQSZut/0iasr5t2J+xOwlNlo49PG1yx9fr/odH8O9PjBZoxFBEPudRpQ6V5aO
W6VwfjvXpw63lgilMknJZY39cVykn89JSqyoKhIzZztVLv3jpi1u72PmFgTDlnux
Rj6cbotXq0+vH1jvDDWo9GOV9p4sK7K6uHOatHnBL8BYZmryV87lUAWYUYyxYMxA
2vbu3aIFxG31A7TUtd6TU0x3Z9G+lGq4SvY4L+jLBMwdgNYfQQtXW2WcPkxYLI8g
kKGouw7JJiP/bSmRWfQVny8tO/k59M3aROxSkEtyV2Me1FGUufYhbwxxTB/HsAOO
okae+HBhvndaBX6aiqnay9TsM6vjxvcIPB6cX+m2jYqrSak0tXESJx768SDmZID4
/J33J38Ck6GAKwaEJfXfnlXh3ONELaOMzhcgF+Qi9BNwUmgzae5gqcaYvylswFwt
IEOSs4V9KCF9queD7Q1EjA8AuGIGx60yA6gp9cewrV7pp1kC032AXEIVXPBE21Vm
NC7OV50gACr16SyzGFAtUlYGO2bChsL1HU/QeZe0qVPfXMFNJ3ubdCN2lp+JcDMq
pbCEeLGOhq+u+OPpPRUy8Ag+9SnMyroxEsWL96kU/rjcACu7UUdnLj5up3rF8xEu
MLAy7ZLkiZgKyYU9QDwPs44xOt8aOYKAHNDKMjOYR9gtyZ9+YqeMAnReWCZ9nT2V
4kx/Ik+Mr62lRHBfMwcK0WQDptWXZ3jad4Z0n1zGVk03mxmjgzYL9Jyy8Tlv/85/
REQdBW8Aw8BaYYrNlYozItV2neH0IZ4N1+oFvr0IbrmxgspzP27OEQAuCM5zJxOc
iEazIRo9NlHGTiV9H0gVc+VDQShsVPNmoyxsQn54Q4Ek+GQqzz/e57HBISu+RP14
8KHKDj/wZKSvhJDsevFLkKq/IyM0ChBpt8777fIMQ6Vd7Sax6tDZ0GDt+6Iqhf+G
DF1cOEnIl6hTbsKZ1/Qyz7SxHQzcBCF0smWGGRrMzETWrMG4DxI1tzNHLTsjG60K
gWBc6BiT8EKoYxcQsHYh3Iv5dHflUoRkcuiqC4HO5oITTCBhPi3i/C4k1Y/rM/hz
EbCRpCtgg/46dqbxv5wMpekIMETLL0yT1ZqbQHvR8/0lWMNKyAJCnuY5CB5nwIEE
HINKskreNBOQvAKr9qpNRbreDXPItYfLU8Q9kUjFKXsWAW4FmTOGcHuv4WKmHJTW
gwIDAQAB
-----END PUBLIC KEY-----"""

SECRET_KEY_HEX = "9c9850d40bdfbecb0ae6e13b5abb590d4aabb14f2babc90559171a1070107350eea7d25bcdc6397697e4f79791e148c75202383aeed4c716b987213af2b29ce9fe41a919bf6e3b10d79e01283e018fcd96cd204a6d80d1bf8b868345e8faa1d3aa7d64e78614b25aa62afb46ab0052466cfd3776cb36467560d2047915142a62c8f1a773ead694c1c397ec56e37026f6d0a52f629e1bc77a13fdf0ac9f3935e224708d0af353afa3a4d64b5c893dfc576d8c4f70bcd94bf72d1a359c48e976a59fcca3c65059bdcafe77bab09da67ab90692ef19e727cce176b06ee0febb83dcf86842201a3e0230091984676b881687677a8049601a863b7a21c5a09f0fb3fb"

async def main():
    if PUBLIC_KEY_PEM.startswith("-----BEGIN PUBLIC KEY-----\n..."):
        print("Please replace PUBLIC_KEY_PEM and SECRET_KEY_HEX with real values from the dashboard!")
        return

    print(f"[*] Simulating AI Agent: {AGENT_ID}")
    
    # 1. Encrypt the secret key with the public key
    print("[*] Encrypting secret key using RSA Public Key...")
    public_key = serialization.load_pem_public_key(PUBLIC_KEY_PEM.encode('utf-8'))
    encrypted_data = public_key.encrypt(
        SECRET_KEY_HEX.encode('utf-8'),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    encrypted_secret_base64 = base64.b64encode(encrypted_data).decode('utf-8')
    
    # 2. Authenticate
    print("[*] Authenticating with Gateway...")
    async with httpx.AsyncClient() as client:
        response = await client.post(
            GATEWAY_AUTH_URL,
            json={
                "agent_id": AGENT_ID,
                "encrypted_secret": encrypted_secret_base64
            }
        )
        
        if response.status_code != 200:
            print(f"[!] Authentication failed: {response.status_code} {response.text}")
            return
            
        token = response.json()["access_token"]
        print(f"[+] Authentication successful! Received JWT Token: {token[:20]}...")
        
        # 3. Use Proxy
        print(f"[*] Accessing target service via Proxy: {TARGET_URL}/get")
        proxy_response = await client.get(
            f"{GATEWAY_PROXY_URL}/get",
            headers={
                "Authorization": f"Bearer {token}",
                "X-Target-Url": TARGET_URL
            }
        )
        
        if proxy_response.status_code == 200:
            print("[+] Proxy request successful! Response:")
            print(proxy_response.text)
        else:
            print(f"[!] Proxy request failed with status {proxy_response.status_code}: {proxy_response.text}")

if __name__ == "__main__":
    asyncio.run(main())
