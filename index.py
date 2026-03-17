from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import hashlib
import json
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

TOKEN = "7dHLYUayTyKGYUSw"
ENCODING_AES_KEY = "mU6VpfWvFdrIrFNoKvwqRRXTvVfM0KKh9v7A2Nqgn68"

def decrypt_echostr(encrypted_echostr):
    """解密企业微信的echostr"""
    try:
        ciphertext = base64.b64decode(encrypted_echostr)
        key = base64.b64decode(ENCODING_AES_KEY + '=')

        cipher = Cipher(algorithms.AES(key), modes.CBC(key[:16]), backend=default_backend())
        decryptor = cipher.decryptor()
        decrypted = decryptor.update(ciphertext) + decryptor.finalize()

        pad = decrypted[-1]
        if pad >= 1 and pad <= 32:
            decrypted = decrypted[:-pad]

        result = decrypted.decode('utf-8')
        msg = result[20:]
        return msg
    except Exception as e:
        print(f"解密异常: {e}")
        return encrypted_echostr

def verify_signature(signature, timestamp, nonce, echostr):
    """验证企业微信签名"""
    tmp_list = [TOKEN, timestamp, nonce, echostr]
    tmp_list.sort()
    tmp_str = ''.join(tmp_list)
    sha1 = hashlib.sha1()
    sha1.update(tmp_str.encode('utf-8'))
    hash_str = sha1.hexdigest()
    print(f"签名验证: 计算={hash_str}, 接收={signature}, 匹配={hash_str == signature}")
    return hash_str == signature

class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        """处理GET请求"""
        parsed_url = urlparse(self.path)
        params = parse_qs(parsed_url.query)

        print(f"收到GET请求: {self.path}")
        print(f"查询参数: {params}")

        # 无参数
        if not params:
            self.send_response(200)
            self.send_header('Content-type', 'text/plain; charset=utf-8')
            self.end_headers()
            self.wfile.write('企业微信Webhook服务运行正常'.encode('utf-8'))
            return

        # 获取参数
        signature = params.get('msg_signature', [''])[0]
        timestamp = params.get('timestamp', [''])[0]
        nonce = params.get('nonce', [''])[0]
        encrypted_echostr = params.get('echostr', [''])[0]

        print(f"signature={signature}, timestamp={timestamp}, nonce={nonce}, echostr={encrypted_echostr[:20]}...")

        # 验证签名
        if not verify_signature(signature, timestamp, nonce, encrypted_echostr):
            print("❌ 签名验证失败")
            self.send_response(400)
            self.send_header('Content-type', 'text/plain; charset=utf-8')
            self.end_headers()
            self.wfile.write('签名验证失败'.encode('utf-8'))
            return

        # 解密echostr
        decrypted_echostr = decrypt_echostr(encrypted_echostr)
        print(f"解密后的echostr: {decrypted_echostr}")

        print("✅ 验证成功，返回解密后的echostr")
        self.send_response(200)
        self.send_header('Content-type', 'text/plain; charset=utf-8')
        self.end_headers()
        self.wfile.write(decrypted_echostr.encode('utf-8'))

    def do_POST(self):
        """处理POST请求"""
        print("收到POST请求")
        self.send_response(200)
        self.send_header('Content-type', 'text/plain; charset=utf-8')
        self.end_headers()
        self.wfile.write('success'.encode('utf-8'))

    def do_HEAD(self):
        """处理HEAD请求"""
        print("收到HEAD请求")
        self.send_response(200)
        self.end_headers()

    def do_OPTIONS(self):
        """处理OPTIONS请求"""
        print("收到OPTIONS请求")
        self.send_response(200)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, HEAD, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', '*')
        self.end_headers()
